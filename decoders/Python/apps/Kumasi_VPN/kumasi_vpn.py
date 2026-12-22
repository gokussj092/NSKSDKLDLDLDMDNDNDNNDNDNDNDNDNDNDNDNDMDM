"""Kumasi VPN 205.0.0 (com.kumasi.kumasivpn) decoder.

Catalog (live): GET url_updater (GitHub raw km.js) -> Base64 ->
XXTEA variant (g92) with key "TekidGen.v1ByTekidoerDevs" truncated to
16 bytes; delta constant is nonstandard (-1703701580 in Java int
arithmetic). Plaintext is JSON {version,reset,message,url_updater,
*_id ad ids,def_time,add_time,Servers,Tweaks}. Most string fields are
additionally obfuscated with po1.i/l: UTF-16 code-unit XOR
[30482,14551,22566,~] by index%4. A generic recursive scan opens every
string whose XOR form scores more printable than the original, so new
fields are covered without a whitelist. url_updater and ad ids are
stripped from the result (data only).

File (.kmv): Base64 of JSON {"KUMASI_CONFIG":{...}} with each byte
shifted -18 (po1.m/k). Inner fields Payload/WSPayload/SNIHost/BUGHost/
DNSHost/V2rayBug/V2RAYLink/UDPIP/UDPPorts/UDPObfs/UDPAuth/ProxySet are
double-Base64 (rb2.l/j); Server is a nested JSON string whose fields
use the same po1 XOR as catalog servers. Expiry/DeviceID/root/install
and password (isPassON/MyPass, stored in clear) are client checks
only: everything opens offline, no credential required.
QR export carries the same .kmv payload text (no prefix); cloud export
uploads the same bytes to Firebase Storage as <27-char key>.kmv.
"""
import base64
import json
import struct

_KEY = b"TekidGen.v1ByTek"  # first 16 bytes of TekidGen.v1ByTekidoerDevs
_DELTA = 0x9A7393B4  # (-1703701580) & 0xffffffff, g92 variant
_STRIP = {"url_updater", "banner_id", "nat_banner_id", "app_open_id",
          "interst_id", "reward_id"}
_DOUBLE_B64 = {"Payload", "WSPayload", "SNIHost", "BUGHost", "DNSHost",
               "V2rayBug", "V2RAYLink", "UDPIP", "UDPPorts", "UDPObfs",
               "UDPAuth", "ProxySet"}


def _mx(total, y, z, p, e, k):
    return ((((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) +
             ((y >> 3) ^ ((z << 4) & 0xFFFFFFFF))) & 0xFFFFFFFF) ^ \
           (((total ^ y) + (k[(p & 3) ^ e] ^ z)) & 0xFFFFFFFF)


def _xxtea_decrypt(data, key=_KEY):
    if len(data) % 4 or len(data) < 8:
        raise ValueError("bad xxtea length")
    n = len(data) // 4
    v = list(struct.unpack("<%dI" % n, data))
    k = list(struct.unpack("<4I", key[:16].ljust(16, b"\0")))
    rounds = 6 + 52 // n
    total = (rounds * _DELTA) & 0xFFFFFFFF
    y = v[0]
    while rounds:
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(total, y, z, p, e, k)) & 0xFFFFFFFF
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(total, y, z, 0, e, k)) & 0xFFFFFFFF
        y = v[0]
        total = (total - _DELTA) & 0xFFFFFFFF
        rounds -= 1
    out = struct.pack("<%dI" % n, *v)
    length = struct.unpack("<I", out[-4:])[0]
    if not (len(out) - 7 <= length <= len(out) - 4):
        raise ValueError("bad xxtea plaintext length")
    return out[:length]


def _xxtea_encrypt(plain, key=_KEY):
    """Inverse of _xxtea_decrypt (synthetic tests / round-trip)."""
    pad = (4 - (len(plain) + 4) % 4) % 4
    data = plain + b"\0" * pad + struct.pack("<I", len(plain))
    n = len(data) // 4
    v = list(struct.unpack("<%dI" % n, data))
    k = list(struct.unpack("<4I", key[:16].ljust(16, b"\0")))
    rounds = 6 + 52 // n
    total = 0
    z = v[n - 1]
    for _ in range(rounds):
        total = (total + _DELTA) & 0xFFFFFFFF
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _mx(total, y, z, p, e, k)) & 0xFFFFFFFF
            z = v[p]
        y = v[0]
        v[n - 1] = (v[n - 1] + _mx(total, y, z, n - 1, e, k)) & 0xFFFFFFFF
        z = v[n - 1]
    return struct.pack("<%dI" % n, *v)


def _xor16(text):
    raw = text.encode("utf-16-le", "surrogatepass")
    units = struct.unpack("<%dH" % (len(raw) // 2), raw)
    keys = (30482, 14551, 22566)
    out = [(~u) & 0xFFFF if i % 4 == 3 else u ^ keys[i % 4]
           for i, u in enumerate(units)]
    return struct.pack("<%dH" % len(out), *out).decode(
        "utf-16-le", "surrogatepass")


def _score(text):
    bad = 0
    for ch in text:
        o = ord(ch)
        if (o < 0x20 and ch not in "\n\r\t") or 0x7F <= o <= 0x9F or \
           0x2E80 <= o <= 0xD7FF or 0xE000 <= o <= 0xF8FF or \
           0xF900 <= o <= 0xFAFF or 0xFF00 <= o <= 0xFFEF:
            bad += 1
    return len(text) - 2 * bad


def _open_string(text, stats):
    if not text:
        return text
    stats["nonempty"] += 1
    decoded = _xor16(text)
    if _score(decoded) > _score(text):
        stats["opened"] += 1
        best = decoded
    else:
        best = text
    if _score(best) < len(best) * 0.6:
        stats["sealed"] += 1
    return best


def _scan(value, stats):
    if isinstance(value, dict):
        return {k: _scan(v, stats) for k, v in value.items()}
    if isinstance(value, list):
        return [_scan(v, stats) for v in value]
    if isinstance(value, str):
        return _open_string(value, stats)
    return value


def decode_catalog(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8-sig")
    raw = base64.b64decode("".join(text.split()), validate=True)
    doc = json.loads(_xxtea_decrypt(raw).decode("utf-8"))
    if not isinstance(doc, dict) or "Servers" not in doc:
        raise ValueError("not a Kumasi catalog")
    stats = {"nonempty": 0, "opened": 0, "sealed": 0}
    doc = _scan(doc, stats)
    for key in _STRIP:
        doc.pop(key, None)
    if stats["sealed"]:
        doc["decryptionStatus"] = {
            "status": "partial", "sealedFields": stats["sealed"],
            "openedFields": stats["opened"],
            "nonemptyFields": stats["nonempty"]}
    return doc


def _double_b64_open(value):
    try:
        once = base64.b64decode(value, validate=True)
        return base64.b64decode(once, validate=True).decode("utf-8")
    except Exception:
        return value


def decode_file(raw):
    if isinstance(raw, bytes):
        text = raw.decode("utf-8-sig")
    else:
        text = raw
    shifted = base64.b64decode("".join(text.split()), validate=True)
    plain = bytes((b + 18) & 0xFF for b in shifted)
    doc = json.loads(plain.decode("utf-8"))
    cfg = doc.get("KUMASI_CONFIG") if isinstance(doc, dict) else None
    if not isinstance(cfg, dict):
        raise ValueError("not a Kumasi .kmv config")
    stats = {"nonempty": 0, "opened": 0, "sealed": 0}
    for key, value in list(cfg.items()):
        if key in _DOUBLE_B64 and isinstance(value, str) and value:
            cfg[key] = _double_b64_open(value)
        elif key == "Server" and isinstance(value, str) and value.strip():
            try:
                server = json.loads(value)
            except ValueError:
                server = None
            if isinstance(server, dict):
                cfg[key] = _scan(server, stats)
    if stats["sealed"]:
        doc["decryptionStatus"] = {
            "status": "partial", "sealedFields": stats["sealed"]}
    return doc


def decode(raw):
    """Bridge entry: catalog text or .kmv bytes (generic fallback)."""
    text = raw.decode("utf-8-sig") if isinstance(raw, bytes) else raw
    try:
        return decode_file(text)
    except Exception:
        return decode_catalog(text)
