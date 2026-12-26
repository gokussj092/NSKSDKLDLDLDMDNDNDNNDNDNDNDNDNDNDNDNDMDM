#!/usr/bin/env python3
"""
VMX VPN PLUS 1.1 (com.vmxplus.vpn) decoder for SP-DECODE CAT174.

Routes covered (all verified against the APK + live server, 2026-12-25):
  * Live catalog: GET zh4x.fun .../servers -> AES-CBC master envelope ->
    JSON regions[].servers[]; each credentials_payload is Base64
    AES-GCM (IV 12) under the field key -> {host, auth_user, auth_pass,
    v2ray_config}. v2ray_secret travels inside the catalog JSON.
  * File .h4x v1 ("Maxima Compatibilidad / Cifrado Offline"):
        0x01 || IV16 || AES-256-CBC/PKCS5(master_key, XML-Properties)
  * File .h4x legacy (no header): IV16 || AES-256-CBC(master_key, XML)
  * File .h4x v2 (default export, online dynamic key):
        0x02 || uint32BE(yyyyMMdd) || IV16 || AES-256-CBC(dynamic_key, XML)
    dynamic_key (32 raw bytes) is fetched per date from POST .../key,
    delivered AES-CBC-encrypted under the master key as JSON {"key": hex}.
    NOTE: on 2026-12-25 the server answered 403
    "Legacy signature disabled for this client" for this build's
    signature, so v2 files cannot fetch a fresh key right now; a cached
    or externally supplied dynamic key still decrypts them.
  * Sensitive XML fields are encryptField() values:
        Base64( IV16 || AES-256-CBC(field_key, plaintext) )
    decryptField also accepts Base64( IV12 || AES-256-GCM(field_key, pt) ),
    which is the form the server uses for credentials_payload.

Key derivation (native libshare_net.so):
  master_key = SHA256^1000(MASTER_SEED || cert_sha256_bytes)
  field_key  = SHA256^1000((v2ray_secret or FALLBACK_SECRET) || cert_bytes)

No text scheme and no cloud-by-ID config route exist in this app.

Stdlib only.
Selftest:  python3 vmx_decoder.py --selftest
Live check (counts only, no credentials printed):
           python3 vmx_decoder.py --live-check
"""
import base64
import hashlib
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

# Pure-stdlib AES (enc/dec block) + CBC + GCM decrypt, for H4X decoders.
import os
def _sboxes():
    def mul(a, b):
        r = 0
        while b:
            if b & 1: r ^= a
            a = ((a << 1) ^ 0x11b) & 0xff if a & 0x80 else a << 1
            b >>= 1
        return r
    s = []; si = [0] * 256
    for i in range(256):
        inv = 0
        if i:
            inv = 1; base, exp = i, 254
            while exp:
                if exp & 1: inv = mul(inv, base)
                base = mul(base, base); exp >>= 1
        y = inv
        for k in range(1, 5): y ^= ((inv << k) | (inv >> (8 - k))) & 0xff
        v = (y ^ 0x63) & 0xff; s.append(v); si[v] = i
    return s, si, mul
_S, _SI, _mul = _sboxes()
_R = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54, 108, 216, 171, 77]
_MUL = {c: [_mul(x, c) for x in range(256)] for c in (2, 3, 9, 11, 13, 14)}
def _expand(key):
    nk = len(key) // 4; w = [list(key[i*4:i*4+4]) for i in range(nk)]
    for i in range(nk, 4 * (nk + 7)):
        t = list(w[i-1])
        if i % nk == 0: t = [_S[t[1]] ^ _R[i//nk-1], _S[t[2]], _S[t[3]], _S[t[0]]]
        elif nk > 6 and i % nk == 4: t = [_S[x] for x in t]
        w.append([w[i-nk][j] ^ t[j] for j in range(4)])
    return w
def _aes_enc_block(key, block, w=None):
    nk = len(key) // 4; nr = nk + 6; w = w or _expand(key)
    st = [block[i] ^ w[i//4][i % 4] for i in range(16)]
    for rnd in range(1, nr + 1):
        st = [_S[x] for x in st]
        old = list(st)
        for r in range(4):
            for c in range(4): st[c*4+r] = old[((c+r) % 4)*4+r]
        if rnd < nr:
            for c in range(4):
                a = st[c*4:c*4+4]
                st[c*4+0] = _MUL[2][a[0]] ^ _MUL[3][a[1]] ^ a[2] ^ a[3]
                st[c*4+1] = a[0] ^ _MUL[2][a[1]] ^ _MUL[3][a[2]] ^ a[3]
                st[c*4+2] = a[0] ^ a[1] ^ _MUL[2][a[2]] ^ _MUL[3][a[3]]
                st[c*4+3] = _MUL[3][a[0]] ^ a[1] ^ a[2] ^ _MUL[2][a[3]]
        for i in range(16): st[i] ^= w[rnd*4+i//4][i % 4]
    return bytes(st)
def _aes_dec_block(key, block, w=None):
    nk = len(key) // 4; nr = nk + 6; w = w or _expand(key)
    st = [block[i] ^ w[nr*4+i//4][i % 4] for i in range(16)]
    for rnd in range(nr-1, 0, -1):
        old = list(st)
        for r in range(4):
            for c in range(4): st[c*4+r] = old[((c-r) % 4)*4+r]
        st = [_SI[x] for x in st]
        for i in range(16): st[i] ^= w[rnd*4+i//4][i % 4]
        for c in range(4):
            a = st[c*4:c*4+4]
            st[c*4+0] = _MUL[14][a[0]] ^ _MUL[11][a[1]] ^ _MUL[13][a[2]] ^ _MUL[9][a[3]]
            st[c*4+1] = _MUL[9][a[0]] ^ _MUL[14][a[1]] ^ _MUL[11][a[2]] ^ _MUL[13][a[3]]
            st[c*4+2] = _MUL[13][a[0]] ^ _MUL[9][a[1]] ^ _MUL[14][a[2]] ^ _MUL[11][a[3]]
            st[c*4+3] = _MUL[11][a[0]] ^ _MUL[13][a[1]] ^ _MUL[9][a[2]] ^ _MUL[14][a[3]]
    old = list(st)
    for r in range(4):
        for c in range(4): st[c*4+r] = old[((c-r) % 4)*4+r]
    st = [_SI[x] for x in st]
    for i in range(16): st[i] ^= w[i//4][i % 4]
    return bytes(st)
def _cbc_encrypt(key, plaintext, iv=None):
    iv = iv or os.urandom(16)
    pad = 16 - (len(plaintext) % 16)
    data = plaintext + bytes([pad]) * pad
    out = b""; prev = iv; w = _expand(key)
    for i in range(0, len(data), 16):
        blk = bytes(data[i+j] ^ prev[j] for j in range(16))
        prev = _aes_enc_block(key, blk, w); out += prev
    return iv + out
def _cbc_decrypt(key, blob):
    if len(blob) < 32 or (len(blob) - 16) % 16:
        raise ValueError("invalid CBC envelope length")
    out = b""; prev = blob[:16]; w = _expand(key)
    for i in range(16, len(blob), 16):
        blk = blob[i:i+16]; dec = _aes_dec_block(key, blk, w)
        out += bytes(dec[j] ^ prev[j] for j in range(16)); prev = blk
    pad = out[-1]
    if not 1 <= pad <= 16 or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("invalid PKCS5 padding")
    return out[:-pad]
def _ghash(h, data):
    def mul(x, y):
        z = 0; v = y
        for i in range(128):
            if (x >> (127 - i)) & 1: z ^= v
            v = (v >> 1) ^ (0xe1000000000000000000000000000000 if v & 1 else 0)
        return z
    y = 0
    for i in range(0, len(data), 16):
        blk = data[i:i+16].ljust(16, b"\0")
        y = mul(y ^ int.from_bytes(blk, "big"), h)
    return y
def _gcm_decrypt(key, nonce, ct_tag):
    if len(ct_tag) < 16: raise ValueError("short GCM")
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    w = _expand(key)
    h = int.from_bytes(_aes_enc_block(key, bytes(16), w), "big")
    j0 = nonce + b"\0\0\0\1" if len(nonce) == 12 else None
    if j0 is None: raise ValueError("nonce")
    s = _ghash(h, ct.ljust((len(ct) + 15) // 16 * 16, b"\0") +
               (0).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big"))
    expect = bytes(a ^ b for a, b in zip(
        _aes_enc_block(key, j0, w), s.to_bytes(16, "big")))
    if expect != tag: raise ValueError("GCM tag")
    out = b""; ctr = int.from_bytes(j0, "big")
    for i in range(0, len(ct), 16):
        ctr = (ctr & ~0xffffffff) | ((ctr + 1) & 0xffffffff)
        ks = _aes_enc_block(key, ctr.to_bytes(16, "big"), w)
        out += bytes(a ^ b for a, b in zip(ct[i:i+16], ks))
    return out
def _gcm_encrypt(key, nonce, pt):
    w = _expand(key)
    h = int.from_bytes(_aes_enc_block(key, bytes(16), w), "big")
    j0 = nonce + b"\0\0\0\1"
    out = b""; ctr = int.from_bytes(j0, "big")
    for i in range(0, len(pt), 16):
        ctr = (ctr & ~0xffffffff) | ((ctr + 1) & 0xffffffff)
        ks = _aes_enc_block(key, ctr.to_bytes(16, "big"), w)
        out += bytes(a ^ b for a, b in zip(pt[i:i+16], ks))
    s = _ghash(h, out.ljust((len(out) + 15) // 16 * 16, b"\0") +
               (0).to_bytes(8, "big") + (len(out) * 8).to_bytes(8, "big"))
    tag = bytes(a ^ b for a, b in zip(
        _aes_enc_block(key, j0, w), s.to_bytes(16, "big")))
    return out + tag


# --- App constants extracted from the APK (keep in code, not in reports) ---
MASTER_SEED = b"3e1eebd0be43a70ce3b0b4599a699525"
FALLBACK_SECRET = b"11f72e27e15f9b1495640021ceaf54cd"
CERT_SHA256 = bytes.fromhex(
    "a9d49a280f4e8f8de3628e9293380bbe2e74ee0ad4263a6ed770f6742d30a5c5"
)
API_BASE = "https://zh4x.fun/api/v1/users/usr_8da3c6f5"

SENSITIVE_FIELDS = (
    "sshServer", "sshUser", "sshPass", "v2rayjson", "proxyPayload",
    "chaveKey", "serverNameKey", "customSNI", "psiphonProtocol",
    "psiphonAuthorizations", "psiphonTargetServerEntry",
)


def _derive(material: bytes) -> bytes:
    x = material
    for _ in range(1000):
        x = hashlib.sha256(x).digest()
    return x


def master_key() -> bytes:
    return _derive(MASTER_SEED + CERT_SHA256)


def field_key(v2ray_secret: str | bytes | None = None) -> bytes:
    if v2ray_secret:
        secret = v2ray_secret.encode() if isinstance(v2ray_secret, str) else v2ray_secret
    else:
        secret = FALLBACK_SECRET
    return _derive(secret + CERT_SHA256)


def decrypt_master_bytes(blob: bytes) -> bytes:
    """decryptBytes(): IV16 || AES-256-CBC(master_key)."""
    return _cbc_decrypt(master_key(), blob)


def encrypt_master_bytes(plaintext: bytes) -> bytes:
    return _cbc_encrypt(master_key(), plaintext)


def decrypt_field(value: str, v2ray_secret: str | bytes | None = None) -> str:
    """decryptField(): Base64 GCM(IV12) first, CBC(IV16) fallback."""
    if not value:
        return ""
    raw = base64.b64decode(value)
    key = field_key(v2ray_secret)
    try:
        return _gcm_decrypt(key, raw[:12], raw[12:]).decode("utf-8")
    except Exception:
        return _cbc_decrypt(key, raw).decode("utf-8")


def encrypt_field(plaintext: str, v2ray_secret: str | bytes | None = None) -> str:
    """encryptField(): Base64( IV16 || AES-256-CBC(field_key) )."""
    if not plaintext:
        return ""
    return base64.b64encode(
        _cbc_encrypt(field_key(v2ray_secret), plaintext.encode("utf-8"))
    ).decode()


def fetch_dynamic_key(date_yyyymmdd: str) -> bytes:
    """POST .../key exactly like Cripto.syncDynamicKey(). Returns 32 bytes.

    Raises RuntimeError with the server error body on non-200 (on
    2026-12-25: 403 "Legacy signature disabled for this client").
    """
    req = json.dumps({
        "client_time": int(time.time()),
        "signature_sha256": CERT_SHA256.hex(),
        "requested_date": date_yyyymmdd,
    }).encode()
    blob = encrypt_master_bytes(req)
    body = json.dumps({"iv": blob[:16].hex(), "ciphertext": blob[16:].hex()}).encode()
    request = urllib.request.Request(
        API_BASE + "/key", data=body, method="POST",
        headers={"Content-Type": "application/json",
                 "X-Client-Signature": CERT_SHA256.hex()},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as resp:
            payload = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"key endpoint HTTP {e.code}: {e.read().decode(errors='replace')}") from e
    plain = _cbc_decrypt(
        master_key(),
        bytes.fromhex(payload["iv"]) + bytes.fromhex(payload["ciphertext"]),
    )
    key = bytes.fromhex(json.loads(plain)["key"])
    if len(key) != 32:
        raise ValueError("dynamic key is not 32 bytes")
    return key


def parse_properties_xml(xml_bytes: bytes) -> dict:
    root = ET.fromstring(xml_bytes.decode("utf-8"))
    out = {}
    for entry in root.iter("entry"):
        out[entry.get("key")] = entry.text or ""
    return out


def decode_h4x(data: bytes, dynamic_key: bytes | None = None,
               v2ray_secret: str | bytes | None = None,
               fetch_key: bool = False) -> dict:
    """Decode a .h4x file. Returns {version, date, properties, fields}
    where `fields` has sensitive values decrypted (best effort: a field
    that fails stays sealed and is listed in `sealed_fields`)."""
    if not data:
        raise ValueError("empty file")
    version, date = "legacy", None
    if data[0] == 1:
        version, xml = "v1-offline", decrypt_master_bytes(data[1:])
    elif data[0] == 2:
        if len(data) < 5:
            raise ValueError("corrupt v2 file")
        version = "v2-dynamic"
        date = str(struct.unpack(">I", data[1:5])[0])
        key = dynamic_key
        if key is None and fetch_key:
            key = fetch_dynamic_key(date)
        if key is None:
            raise ValueError(f"dynamic key required for date {date} (v2 file)")
        xml = _cbc_decrypt(key, data[5:])
    else:
        xml = decrypt_master_bytes(data)
    props = parse_properties_xml(xml)
    fields, sealed = {}, []
    for name, value in props.items():
        if name in SENSITIVE_FIELDS and value:
            try:
                fields[name] = decrypt_field(value, v2ray_secret)
            except Exception:
                fields[name] = value
                sealed.append(name)
        else:
            fields[name] = value
    return {"version": version, "date": date, "properties": props,
            "fields": fields, "sealed_fields": sealed}


def _open_catalog_credentials(catalog):
    """Decrypt every credentials_payload in place and drop the raw
    encrypted field plus v2ray_secret: result is decrypted data only.
    node_regions/method_regions repeat servers, so open those too.
    Returns (servers, sealed) counted on the main regions list."""
    secret = catalog.pop("v2ray_secret", None)
    servers = sealed = 0
    for section in ("regions", "node_regions", "method_regions"):
        for region in catalog.get(section, []) or []:
            if not isinstance(region, dict):
                continue
            for server in region.get("servers", []) or []:
                if not isinstance(server, dict):
                    continue
                main = section == "regions"
                if main:
                    servers += 1
                payload = server.pop("credentials_payload", None) or ""
                try:
                    server["credentials"] = json.loads(
                        decrypt_field(payload, secret))
                except Exception:
                    server["credentials_sealed"] = True
                    if main:
                        sealed += 1
    return servers, sealed


def fetch_live_catalog() -> dict:
    """GET .../servers, decrypt master envelope + every
    credentials_payload. Returns the catalog dict with a `credentials`
    object merged into each server (or `credentials_sealed: True`)."""
    request = urllib.request.Request(API_BASE + "/servers")
    with urllib.request.urlopen(request, timeout=30) as resp:
        blob = resp.read()
    catalog = json.loads(decrypt_master_bytes(blob))
    _open_catalog_credentials(catalog)
    return catalog


def _synthetic_xml() -> bytes:
    entries = {
        "file.appVersionCode": "2",
        "file.msg": "synthetic",
        "file.proteger": "1",
        "sshServer": encrypt_field("203.0.113.10"),
        "sshPort": "22",
        "sshUser": encrypt_field("synthetic-user"),
        "sshPass": encrypt_field("synthetic-pass"),
        "tunnelType": "1",
        "customSNI": encrypt_field("sni.example.com"),
        "proxyPayload": encrypt_field("GET / HTTP/1.1[crlf]Host: x[crlf][crlf]"),
        "v2rayjson": "",
        "dnsKey": "",
    }
    body = "".join(
        f'<entry key="{k}">{v}</entry>' for k, v in entries.items()
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<!DOCTYPE properties SYSTEM "http://java.sun.com/dtd/properties.dtd">'
        f"<properties><comment>Archivo de Configuracion</comment>{body}</properties>"
    ).encode()


def selftest() -> None:
    xml = _synthetic_xml()
    # v1 offline
    out = decode_h4x(b"\x01" + encrypt_master_bytes(xml))
    assert out["version"] == "v1-offline" and not out["sealed_fields"], out
    assert out["fields"]["sshServer"] == "203.0.113.10"
    assert out["fields"]["sshUser"] == "synthetic-user"
    assert out["fields"]["sshPass"] == "synthetic-pass"
    assert out["fields"]["customSNI"] == "sni.example.com"
    # legacy, no header
    out = decode_h4x(encrypt_master_bytes(xml))
    assert out["version"] == "legacy" and out["fields"]["sshPass"] == "synthetic-pass"
    # v2 dynamic with a synthetic key
    dyn = bytes(range(32))
    blob = b"\x02" + struct.pack(">I", 20261225) + _cbc_encrypt(dyn, xml)
    out = decode_h4x(blob, dynamic_key=dyn)
    assert out["version"] == "v2-dynamic" and out["date"] == "20261225"
    assert out["fields"]["sshServer"] == "203.0.113.10"
    # v2 without key must fail honestly
    try:
        decode_h4x(blob)
        raise AssertionError("v2 without key should fail")
    except ValueError as e:
        assert "dynamic key required" in str(e)
    # GCM field form (server credentials_payload style)
    raw = os.urandom(12)
    gcm = base64.b64encode(
        raw + _gcm_encrypt(field_key(), raw, b'{"host":"h"}')
    ).decode()
    assert decrypt_field(gcm) == '{"host":"h"}'
    print("selftest OK: v1 + legacy + v2(synthetic key) + GCM/CBC fields")


class DecodeError(ValueError):
    def __init__(self, code):
        super().__init__(code); self.code = code

_APP = {"package": "com.vmxplus.vpn", "version_name": "1.1",
         "version_code": 2, "name": "VMX VPN PLUS"}

def decode(raw, credentials=None):
    """File contract: .h4x bytes -> complete doc or honest partial."""
    if isinstance(raw, str):
        raw = raw.encode()
    try:
        doc = decode_h4x(bytes(raw))
    except ValueError as exc:
        if "dynamic key required" in str(exc):
            return {"app": _APP, "format": "h4x-v2-dynamic",
                    "status": "partial",
                    "decryptionStatus": {"complete": False,
                                         "unresolvedFields": 1,
                                         "locations": ["config"]},
                    "unresolvedFields": ["config"],
                    "note": "v2 dynamic key by date; server denied fresh "
                            "keys to this build (403), config sealed."}
        raise DecodeError("DECODE_FAILED") from exc
    doc = dict(doc); doc["app"] = _APP
    doc.pop("properties", None)  # raw encryptField copy; fields is decrypted
    sealed = doc.pop("sealed_fields", [])
    if sealed:
        doc["status"] = "partial"
        doc["decryptionStatus"] = {"complete": False,
                                   "unresolvedFields": len(sealed),
                                   "locations": sealed}
        doc["unresolvedFields"] = sealed
    return doc

def decode_catalog(raw):
    """Live catalog bytes -> (doc, stats); credentials opened per server."""
    try:
        catalog = json.loads(decrypt_master_bytes(bytes(raw)))
    except Exception as exc:
        raise DecodeError("DECODE_FAILED") from exc
    servers, sealed = _open_catalog_credentials(catalog)
    return catalog, {"sealed": sealed, "servers": servers}


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    elif "--live-check" in sys.argv:
        cat = fetch_live_catalog()
        servers = [s for r in cat.get("regions", []) for s in r.get("servers", [])]
        sealed = sum(1 for s in servers if s.get("credentials_sealed"))
        with_user = sum(1 for s in servers if (s.get("credentials") or {}).get("auth_user"))
        with_v2ray = sum(1 for s in servers if (s.get("credentials") or {}).get("v2ray_config"))
        print(f"regions={len(cat.get('regions', []))} servers={len(servers)} "
              f"sealed={sealed} auth_user={with_user} v2ray_config={with_v2ray}")
    else:
        print(__doc__)
