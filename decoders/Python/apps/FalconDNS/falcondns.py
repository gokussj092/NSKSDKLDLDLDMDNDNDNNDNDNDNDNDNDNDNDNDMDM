#!/usr/bin/env python3
"""FalconDNS 1.0 (com.example.falcondns) decoder for SP-DECODE (CAT 173).
Credits: SP-DECODE / Ghost Developer (@GhostDeve).

Format (verified against FalconDNS-v3.apk, parser class Ld1/a):
    falcon://<standard Base64 of a UTF-8 JSON object>
    {"d": server_domain, "i": server_ip, "s": subscription_id (UUID),
     "k": user_key (64 hex chars = 32 bytes)}

The app itself does: strip "falcon://", android.util.Base64.decode,
JSONObject.optString("d"/"i"/"s"/"k"). There is no encryption, no file
format, no cloud-by-id and no built-in server catalog in the APK.

Usage:
    python3 falcondns_decoder.py 'falcon://....'
    python3 falcondns_decoder.py --file code.txt
    echo 'falcon://....' | python3 falcondns_decoder.py -
"""
import base64
import binascii
import json
import re
import sys
import uuid

SCHEME = "falcon://"
FIELDS = {
    "d": "server_domain",
    "i": "server_ip",
    "s": "subscription_id",
    "k": "user_key",
}


def decode(text) -> dict:
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8")
    text = text.strip()
    if text.startswith("muslimtunnel://"):
        raise ValueError(
            "not a FalconDNS code: this is a Muslim Tunnel config "
            "(muslimtunnel://, e.g. .smok files); FalconDNS rejects it"
        )
    if not text.lower().startswith(SCHEME):
        raise ValueError("not a FalconDNS code: missing falcon:// prefix")
    payload = text[len(SCHEME):].strip()
    payload += "=" * (-len(payload) % 4)
    try:
        raw = base64.b64decode(payload, validate=False)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid Base64 payload: {exc}") from exc
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"payload is not UTF-8 JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("payload JSON is not an object")

    result = {"app": {"package": "com.example.falcondns",
                      "version_name": "1.0", "version_code": 1,
                      "name": "FalconDNS"}, "format": "falcon-text"}
    for short, name in FIELDS.items():
        value = obj.get(short, "")
        if not isinstance(value, str):
            value = str(value)
        result[name] = value
    extra = {k: v for k, v in obj.items() if k not in FIELDS}
    if extra:
        result["extra_fields"] = extra

    warnings = []
    if not result["server_domain"]:
        warnings.append("d (server_domain) is empty")
    if result["server_ip"] and not re.fullmatch(
        r"\d{1,3}(\.\d{1,3}){3}", result["server_ip"]
    ):
        warnings.append("i (server_ip) is not an IPv4 address")
    if result["subscription_id"]:
        try:
            uuid.UUID(result["subscription_id"])
        except ValueError:
            warnings.append("s (subscription_id) is not a UUID")
    if result["user_key"] and not re.fullmatch(r"[0-9a-fA-F]{64}", result["user_key"]):
        warnings.append("k (user_key) is not 64 hex chars (32 bytes)")
    if warnings:
        result["warnings"] = warnings
    result["protocol"] = "FalconDNS custom DNS tunnel (UDP/TCP/DoH/DoT, AES-GCM session)"
    return result


def main(argv):
    if len(argv) > 2:
        print(__doc__)
        return 2
    if len(argv) == 2 and argv[1] != "-":
        try:
            with open(argv[1], "r", encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError):
            text = argv[1]
    else:
        text = sys.stdin.read()
    try:
        print(json.dumps(decode(text), indent=2, ensure_ascii=False))
    except ValueError:
        print(json.dumps({"workerError": "DECODE_FAILED"}))
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
