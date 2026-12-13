#!/usr/bin/env python3
"""Looktow VPN 1.0.9 (com.vpn.looktow, versionCode 9) live catalog
decoder for SP-DECODE (CAT 114, 2026-12-13).

POST https://ball-vpnproxy.online/Looktow/update.php with the app params;
response JSON {"config": base64, "isUpdate": true, "PlayIntegrity": false}.
config = AES-256-CBC/PKCS7, IV = 16 zero bytes,
key = SHA-256(CheckSign) where CheckSign is the SHA-1 of the Play signing
certificate (fcb5d628...6517) in hex with ':' inserted after every byte pair.
Plaintext is the full catalog JSON (App/Notify/Online/listIP/Servers/Networks).
No file/text/cloud format exists in the app: live catalog only.
"""
import base64, hashlib, json, sys, urllib.parse, urllib.request

ENDPOINT = "https://ball-vpnproxy.online/Looktow/update.php"
CERT_SHA1 = "bf2310b55c5b21769dce1bb04fb33480634b0648"  # Play cert fcb5d628...6517
UA = "Dalvik/2.1.0 (Linux; U; Android 15; 2409BRN2CL Build/AP3A.240905.015.A2)"

# Pure-python AES-256 decrypt single block (for candidate testing)
def _mul(a,b):
    r=0
    while b:
        if b&1: r^=a
        a=((a<<1)^0x11b)&0xff if a&0x80 else (a<<1)&0xff
        b>>=1
    return r
SBOX=[]
for i in range(256):
    inv=0
    if i:
        for j in range(1,256):
            if _mul(i,j)==1: inv=j; break
    s=inv
    x=inv
    for _ in range(4):
        x=((x<<1)|(x>>7))&0xff; s^=x
    SBOX.append((s^0x63)&0xff)
INV=[0]*256
for i,v in enumerate(SBOX): INV[v]=i
RCON=[1,2,4,8,16,32,64,128,27,54,108,216,171,77]
def expand(key):
    w=[list(key[i:i+4]) for i in range(0,32,4)]
    for i in range(8,60):
        t=list(w[i-1])
        if i%8==0:
            t=[SBOX[t[1]]^RCON[i//8-1],SBOX[t[2]],SBOX[t[3]],SBOX[t[0]]]
        elif i%8==4:
            t=[SBOX[c] for c in t]
        w.append([w[i-8][j]^t[j] for j in range(4)])
    return w
def mul(a,b):
    r=0
    while b:
        if b&1: r^=a
        a=((a<<1)^0x11b)&0xff if a&0x80 else a<<1
        b>>=1
    return r
def decrypt_block(key,blk):
    w=expand(key)
    s=[[blk[r+4*c] for c in range(4)] for r in range(4)]
    def addrk(rnd):
        for c in range(4):
            for r in range(4): s[r][c]^=w[rnd*4+c][r]
    addrk(14)
    for rnd in range(13,0,-1):
        for r in range(4):
            row=[INV[s[r][c]] for c in range(4)]
            s[r]=[row[(c-r)%4] for c in range(4)]
        addrk(rnd)
        for c in range(4):
            a=[s[r][c] for r in range(4)]
            s[0][c]=mul(a[0],14)^mul(a[1],11)^mul(a[2],13)^mul(a[3],9)
            s[1][c]=mul(a[0],9)^mul(a[1],14)^mul(a[2],11)^mul(a[3],13)
            s[2][c]=mul(a[0],13)^mul(a[1],9)^mul(a[2],14)^mul(a[3],11)
            s[3][c]=mul(a[0],11)^mul(a[1],13)^mul(a[2],9)^mul(a[3],14)
    for r in range(4):
        row=[INV[s[r][c]] for c in range(4)]
        s[r]=[row[(c-r)%4] for c in range(4)]
    addrk(0)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def check_sign(sep=":"):
    s = "".join(c + (sep if (i - 1) % 2 == 0 else "") for i, c in enumerate(CERT_SHA1))
    return s[:-1] if sep else s

def decrypt_config(config_b64, sep=":"):
    key = hashlib.sha256(check_sign(sep).encode()).digest()
    ct = base64.b64decode(config_b64)
    out = b""
    prev = bytes(16)
    for i in range(0, len(ct), 16):
        blk = ct[i:i+16]
        dec = decrypt_block(key, blk)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = blk
    pad = out[-1]
    if not 1 <= pad <= 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS7 padding")
    return json.loads(out[:-pad].decode("utf-8"))

def fetch_catalog():
    arr = {"limitTime": 0, "Bonus": 0, "date": "date", "time": 0,
           "install": "com.android.vending", "size": 16034184,
           "sizecls": 7588996, "md5cls": "7a1dba9cce6c6abeec32fa535d9c174d"}
    params = {"array": json.dumps(arr), "AndroidID": "a1b2c3d4e5f60718",
              "Sdkversion": "35", "integrityApi": "655442442128",
              "userAgent": UA, "versionCode": "9", "versionFile": "0",
              "packageName": "com.vpn.looktow", "CheckSign": check_sign(),
              "isUpdate": "true"}
    data = urllib.parse.urlencode(params).encode()
    last = None
    for _ in range(4):
        req = urllib.request.Request(ENDPOINT, data=data,
            headers={"User-Agent": UA, "Content-Type": "application/x-www-form-urlencoded",
                     "Accept-Encoding": "identity", "Connection": "close"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                resp = json.loads(r.read().decode("utf-8"))
            break
        except Exception as e:  # server sometimes truncates chunked body
            last = e
    else:
        raise last
    return decrypt_config(resp["config"])

# ---------------------------------------------------------------------------
# SP-DECODE bridge contract (offline; the broker does the POST above)
# ---------------------------------------------------------------------------

# Result JSON carries only decrypted catalog data: no download/update
# APIs and no ad IDs (owner rule). The live catalog has none of these
# top-level keys today except App.link (update link, dropped below);
# the list is defensive against vendor additions.
_DROP_TOP = ("DefUpdateURL", "updater", "cardLink", "Banner_ID",
             "Interstitial_ID", "Native_ID", "Reward_ID")


def catalog_output(doc):
    """Catalog document for the result JSON: decrypted data only."""
    out = {k: v for k, v in doc.items() if k not in _DROP_TOP}
    app = out.get("App")
    if isinstance(app, dict) and "link" in app:
        out["App"] = {k: v for k, v in app.items() if k != "link"}
    return out


def decode_catalog(raw):
    """Broker response bytes -> decrypted catalog dict (offline).

    ``raw`` is the exact POST response body:
    {"config": base64, "isUpdate": true, "PlayIntegrity": false}.
    A GET without the app params returns a different config that does
    NOT decrypt with the ':' CheckSign, so the broker must POST.
    Raises ValueError on any shape/padding failure (fail closed)."""
    if isinstance(raw, (bytes, bytearray)):
        raw = bytes(raw).decode("utf-8-sig")
    wrapper = json.loads(raw)
    if not isinstance(wrapper, dict) or not isinstance(wrapper.get("config"), str):
        raise ValueError("respuesta sin campo config")
    doc = decrypt_config(wrapper["config"])
    if not isinstance(doc, dict) or not isinstance(doc.get("Servers"), list) \
            or not isinstance(doc.get("Networks"), list):
        raise ValueError("catalogo descifrado sin Servers/Networks")
    return doc


def decode(raw):
    """Supplied-bridge entry point: broker bytes -> result document."""
    return catalog_output(decode_catalog(raw))


def audit_catalog(doc):
    """Sealed-field audit: strings that are strict Base64 decoding to
    >=44 raw bytes (minimum envelope size) and are not pure hex.
    The live catalog (ConfigVersion 339, 11 servers, 17 networks,
    verified 2026-12-13) audits 0: every field is plaintext after the
    single outer envelope. Payloads, HTML detail and OpenVPN profiles
    are plaintext values, not envelopes."""
    import re as _re
    remaining = []
    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
        elif isinstance(node, str) and len(node) >= 60:
            if _re.fullmatch(r"[0-9a-fA-F]+", node) and len(node) % 2 == 0:
                return
            try:
                raw = base64.b64decode(node, validate=True)
            except Exception:
                return
            if len(raw) >= 44:
                remaining.append(path)
    walk(doc, "$")
    return {"remaining": remaining, "ok": not remaining}


def _self_test():
    # check_sign shape: SHA-1 hex with ':' after every byte pair.
    sign = check_sign()
    assert sign.replace(":", "") == CERT_SHA1 and sign.count(":") == 19, sign
    # Known-answer vector: AES-256-CBC/PKCS7, IV zero,
    # key SHA-256(check_sign), plaintext JSON below (generated with an
    # independent AES implementation, not this module).
    vector = "YNb3PPPUwG++9PxlKE+pYuRGfsrzKyUMMIZ7B4egHFyeAsZYNYL+LWIsGOGQCHBcCnh0/czKennQDduJ/d+PiZm0tP8HhM82Abj/FIcjO9g="
    doc = decrypt_config(vector)
    assert doc == {"Servers": [{"Name": "TH 01"}], "Networks": [],
                   "ConfigVersion": "339"}, doc
    # Wrapper contract + catalog_output drops the update link.
    wrapper = json.dumps({"config": vector, "isUpdate": True,
                          "PlayIntegrity": False}).encode()
    assert decode_catalog(wrapper) == doc
    out = catalog_output({"App": {"link": "https://example.invalid/x",
                                   "VersionCode": "1"},
                          "Servers": [], "Networks": []})
    assert out == {"App": {"VersionCode": "1"}, "Servers": [],
                   "Networks": []}, out
    assert audit_catalog(doc)["ok"]
    try:
        decode_catalog(b'{"config": "AAAA"}')
    except Exception:
        pass
    else:
        raise AssertionError("corrupt config must fail closed")
    print("self-test looktow OK")
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        raise SystemExit(_self_test())
    if len(sys.argv) > 1:
        with open(sys.argv[1], "rb") as fh:
            cat = catalog_output(decode_catalog(fh.read()))
    else:
        cat = catalog_output(fetch_catalog())
    json.dump(cat, sys.stdout, ensure_ascii=False, indent=2)
    print()


