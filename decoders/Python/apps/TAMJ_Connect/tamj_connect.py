#!/usr/bin/env python3
"""TAMJ Connect 5.0.18 (com.tamj.secure) decoder for SP-DECODE.

Credits: SP-DECODE / Ghost Developer (@GhostDeve).
Pure standard library.

TAMJ Connect is an OpenCFG client: it operates no servers, has no
live catalog and no cloud config service (subscriptions explicitly
unsupported in-app). Routes:
  * Text plain: tamjconnect://server/<base64url-no-pad(profile JSON)>
    and legacy opencfg://server/<same>. Complete: JSON in clear.
  * File plain: .noc containing profile JSON, or exported bundle
    JSON ({profiles:[...]} / list). Complete.
  * Locked: tamjconnect://locked/<b64url>, OCFGLOCK4./3./2.<b64url>
    text, or .noc with that text, or JSON {format:"opencfg-locked"}.
    Container v4: "OCFG" 04 01 id[16] salt[32] nonceWrap[12]
    nonceData[12] wrappedDEK[48] AES-256-GCM(DEK, profile JSON).
    The KEK is derived only inside libopencfg_lock.so
    (NativeLockBridge n0/n1, signature + anti-tamper checked), so
    locked payloads stay sealed offline: honest partial with
    decryptionStatus evidence, never presented as complete.
    Device-locked/expiry options live inside the sealed profile.
Output JSON contains decoded data only.
"""
import base64, json, re, sys

LOCKED_PREFIXES = ("tamjconnect://locked/", "tamjconnect://locked?",
                   "opencfg://locked/", "OCFGLOCK4.", "OCFGLOCK3.",
                   "OCFGLOCK2.")
PLAIN_PREFIXES = ("tamjconnect://server/", "opencfg://server/")

def _b64url(s):
    s = "".join(str(s).split()).strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

def _count_fields(obj):
    if isinstance(obj, dict):
        return sum(_count_fields(v) for v in obj.values()) or 1
    if isinstance(obj, list):
        return sum(_count_fields(v) for v in obj)
    return 1

def _locked_doc(raw_bytes, source):
    doc = {"format": "opencfg-locked", "source": source,
           "containerBytes": len(raw_bytes)}
    if len(raw_bytes) >= 5 and raw_bytes[:4] == b"OCFG":
        doc["containerVersion"] = raw_bytes[4]
        if raw_bytes[4] == 4 and len(raw_bytes) >= 143:
            doc["options"] = raw_bytes[5]
            doc["headerBytes"] = 78
            doc["wrappedKeyBytes"] = 48
            doc["sealedPayloadBytes"] = len(raw_bytes) - 126
        elif raw_bytes[4] == 3:
            doc["sealedPayloadBytes"] = max(0, len(raw_bytes) - 50)
    doc["decryptionStatus"] = {
        "complete": False,
        "sealedFields": 1,
        "reason": "Locked profile sealed with AES-256-GCM; KEK is "
                  "derived only inside the app native library "
                  "(signature-checked), no offline key available.",
        "locations": ["profile"],
    }
    return doc, {"fields": 0, "sealed": 1, "complete": False}

def decode_text(text):
    if isinstance(text, bytes):
        text = text.decode()
    t = text.strip()
    low = t.lower()
    for p in PLAIN_PREFIXES:
        if low.startswith(p):
            doc = json.loads(_b64url(t[len(p):]))
            return doc, {"fields": _count_fields(doc), "sealed": 0,
                         "complete": True}
    for p in LOCKED_PREFIXES:
        if low.startswith(p.lower()):
            payload = t[len(p):].split("?")[0].split("&")[0] \
                if p.endswith("?") else t[len(p):]
            # locked? form carries the blob as a query value
            if p.endswith("?") and "=" in t[len(p):]:
                payload = t[len(p):].split("=", 1)[1].split("&")[0]
            return _locked_doc(_b64url(payload), p.rstrip("/?"))
    if t.startswith("{") or t.startswith("["):
        return decode_file(t)
    raise ValueError("unsupported TAMJ Connect text format")

def decode_file(raw):
    if isinstance(raw, bytes):
        raw = raw.decode()
    t = raw.strip()
    low = t.lower()
    if any(low.startswith(p.lower()) for p in LOCKED_PREFIXES + PLAIN_PREFIXES):
        return decode_text(t)
    doc = json.loads(t)
    if isinstance(doc, dict) and doc.get("format") == "opencfg-locked":
        # JSON locked envelope: payload stays sealed, keep metadata only
        keep = {k: v for k, v in doc.items()
                if k not in ("data", "payload", "ciphertext")}
        keep["decryptionStatus"] = {
            "complete": False, "sealedFields": 1,
            "reason": "opencfg-locked JSON envelope; native-derived KEK.",
            "locations": ["profile"]}
        return keep, {"fields": 0, "sealed": 1, "complete": False}
    return doc, {"fields": _count_fields(doc), "sealed": 0, "complete": True}

def decode(raw):
    return decode_file(raw)[0]

def _selftest():
    profile = {"id": "x", "name": "Test", "host": "example.com",
               "port": 443, "username": "u", "password": "p",
               "payload": "GET / HTTP/1.1[crlf]", "sni": "example.com"}
    blob = base64.urlsafe_b64encode(
        json.dumps(profile).encode()).decode().rstrip("=")
    for prefix in PLAIN_PREFIXES:
        doc, st = decode_text(prefix + blob)
        assert doc == profile and st["sealed"] == 0 and st["complete"]
    doc, st = decode_file(json.dumps({"profiles": [profile]}))
    assert st["complete"] and st["fields"] >= 8
    fake = b"OCFG" + bytes([4, 1]) + bytes(72) + bytes(48) + bytes(40)
    locked = "OCFGLOCK4." + base64.urlsafe_b64encode(fake).decode().rstrip("=")
    doc, st = decode_text(locked)
    assert not st["complete"] and st["sealed"] == 1
    assert doc["containerVersion"] == 4 and doc["sealedPayloadBytes"] == 40
    assert doc["decryptionStatus"]["complete"] is False
    print("selftest OK: plain complete, locked honest-partial")

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] == "--selftest":
        _selftest(); raise SystemExit(0)
    data = open(sys.argv[1], "rb").read()
    doc, stats = decode_file(data)
    print(json.dumps(doc, indent=2, ensure_ascii=False))
    print("stats:", stats, file=sys.stderr)
