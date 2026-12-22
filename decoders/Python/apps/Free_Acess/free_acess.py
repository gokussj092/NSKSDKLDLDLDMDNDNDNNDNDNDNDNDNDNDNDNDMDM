#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Free Acess (com.freeacess.apk) 1.0/code 1157, SocksRevive VOID family.

File route (.skvoid/.sksrv, already registered generic suffixes):
  Legacy export: three dot-separated Base64 segments (salt, nonce,
  ciphertext+16B GCM tag), PBKDF2-HMAC-SHA256(password, salt, 1000,
  16B AES-128-GCM) -- the generic AES profile already in SP-DECODE for
  .skvoid/.sksrv. Plaintext is the shared-preferences XML.
  New export wrapper "SRV3" (NativeConfigProtector, libnqvbkrt.so,
  reversed and oracle-verified by emulation 2026-12-21):
    "SRV3" || 0x01 || salt16 || nonce16 || u32be(len) || ct || mac32
    material = SHA256(A16||salt||str1||"|"||str2||"|"||B15||"|"||C16)
             || SHA256(str2||"|"||C16||"|"||str1)
      (A/B/C are XOR-obfuscated constants in the native library)
    encKey = HMAC-SHA256(material, material||"|ENC|"||nonce)
    macKey = HMAC-SHA256(material, material||"|MAC|"||salt)
    keystream block i (from 1) = HMAC-SHA256(encKey, nonce||u32be(i))
    mac = HMAC-SHA256(macKey, header||ct)
  The Java wrapper that supplies str1/str2 is native-ized by the app
  protector, so this decoder tries the plausible app-bound pairs
  (package / signing-certificate fingerprints and family constants);
  the MAC authenticates the right pair, a wrong pair never yields
  output. If no candidate authenticates, the file is reported as an
  honest partial (sealed), never as complete. A real exported sample
  is still missing to pin the exact pair and inner layer; the inner
  payload is handled as generic-AES text, XML, JSON or plain text.

No text scheme, no cloud route.

Live catalog (CAT 166 same tanda, supplied CONNECTED): the broker
GETs {panel}/api/mobile/config/secure-main?key=<online access key>
&device_key=<device_key1>&v=2 with UA SocksRevive/secure-online-native
and X-Secure-Online: 2. Panel origin and access key live only in
server env (SPDECODE_FREE_ACESS_PANEL_URL /
SPDECODE_FREE_ACESS_ACCESS_KEY, private token ZIP), never in git.
  device_key1 = SHA256 hex("VOIDPRO_ONLINE_DEVICE_KEY_1_V2|"
    + package + "|" + synthetic android id + "|" + cert SHA256 hex)
  AES key = SHA256 bytes("VOIDPRO_REMOTE_MAIN_JSON_AES_V2|"
    + device_key1); reply JSON {ok, v:2, alg:AES-256-GCM, iv, data,
    tag} (Base64). Plaintext groups[].profiles[] carry a clear
    cachedSettingsJson per profile (verified live 2026-12-21:
    4 groups, 14 profiles, 448 settings fields, 282 non-empty,
    0 sealed). An invalid/revoked key answers HTTP 404 {ok:false}:
    the broker degrades honestly (REMOTE_PROVIDER_UNAVAILABLE, no
    invented/empty catalog) and the file route stays available.
    Layout HTML / logo / marketplace theme fields are presentation,
    not config data, and are dropped from the result; a non-empty
    cachedConfigBase64 (device-bound blob) would count sealed.

Usage: python3 free_acess.py <file.skvoid> [-o out.json]
Requires: cryptography (AES-GCM) for the legacy/inner generic layer.
"""
import argparse
import base64
import binascii
import hashlib
import hmac
import json
import re
import struct
import sys

MAGIC = b"SRV3"
# XOR-decoded native constants (libnqvbkrt.so rodata, keys 0x5A/0x42/0x53).
_A = bytes.fromhex("6768606d67686b624f676370764f7b30")
_B = bytes.fromhex("144952554457444d56405156544456")
_C = bytes.fromhex("707e726762726e5561647260726e6765")
# Legacy generic-AES passwords embedded in the app (d1.d): the 28-char
# one is the .skvoid/.sksrv profile already registered in SP-DECODE.
_GENERIC_PASSWORDS = (b"6pq8YieK$8D2kT4a6Pizv3i56nWi",
                      b"o,lFctYxB&HL1n98J8hP")
_PACKAGE = "com.freeacess.apk"
_CERT_SHA256 = ("a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc")
_CERT_SHA1 = "61ed377e85d386a8dfee6b864bd85b0bfaa5af81"


def _colon(hexstr):
    return ":".join(hexstr[i:i + 2] for i in range(0, len(hexstr), 2))


def _candidate_pairs():
    certs = [_CERT_SHA256, _CERT_SHA256.upper(), _colon(_CERT_SHA256),
             _colon(_CERT_SHA256).upper(), _CERT_SHA1,
             _CERT_SHA1.upper(), _colon(_CERT_SHA1).upper()]
    pairs = []
    for cert in certs:
        pairs += [(_PACKAGE, cert), (cert, _PACKAGE)]
    pairs += [
        (_PACKAGE, _PACKAGE),
        (_PACKAGE, "com.cakedragonvpn.net"),
        ("com.cakedragonvpn.net", _PACKAGE),
        (_PACKAGE, "Free Acess"), ("Free Acess", _PACKAGE),
        (_PACKAGE, "SocksRevive VOID"), ("SocksRevive VOID", _PACKAGE),
        (_GENERIC_PASSWORDS[0].decode(), _GENERIC_PASSWORDS[1].decode()),
        (_GENERIC_PASSWORDS[1].decode(), _GENERIC_PASSWORDS[0].decode()),
        (_PACKAGE, _GENERIC_PASSWORDS[0].decode()),
        (_PACKAGE, _GENERIC_PASSWORDS[1].decode()),
    ]
    seen, out = set(), []
    for pair in pairs:
        if pair not in seen:
            seen.add(pair)
            out.append(pair)
    return out


class FreeAcessDecodeError(ValueError):
    code = "DECODE_FAILED"


def _sha(data):
    return hashlib.sha256(data).digest()


def _hmac(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def _material(salt, str1, str2):
    s1, s2 = str1.encode(), str2.encode()
    return (_sha(_A + salt + s1 + b"|" + s2 + b"|" + _B + b"|" + _C)
            + _sha(s2 + b"|" + _C + b"|" + s1))


def parse_srv3(raw):
    if not isinstance(raw, (bytes, bytearray)):
        raise FreeAcessDecodeError("input must be bytes")
    raw = bytes(raw)
    if len(raw) < 41 + 32 or raw[:4] != MAGIC:
        raise FreeAcessDecodeError("bad SRV3 magic")
    if raw[4] != 1:
        raise FreeAcessDecodeError(f"unsupported SRV3 version {raw[4]}")
    salt, nonce = raw[5:21], raw[21:37]
    length = struct.unpack(">I", raw[37:41])[0]
    if len(raw) != 41 + length + 32:
        raise FreeAcessDecodeError("bad SRV3 length")
    return salt, nonce, raw[41:41 + length], raw[41 + length:], raw[:41 + length]


def open_srv3(raw):
    """Return plaintext bytes if a candidate pair authenticates, else None."""
    salt, nonce, ct, mac, header_ct = parse_srv3(raw)
    for str1, str2 in _candidate_pairs():
        material = _material(salt, str1, str2)
        mac_key = _hmac(material, material + b"|MAC|" + salt)
        if not hmac.compare_digest(_hmac(mac_key, header_ct), mac):
            continue
        enc_key = _hmac(material, material + b"|ENC|" + nonce)
        out = bytearray()
        counter = 1
        while len(out) < len(ct):
            out += _hmac(enc_key, nonce + struct.pack(">I", counter))
            counter += 1
        return bytes(a ^ b for a, b in zip(ct, out))
    return None


def _generic_aes_open(raw):
    """Legacy .skvoid/.sksrv generic AES-GCM/PBKDF2 text, or None."""
    try:
        text = raw.decode("utf-8").strip()
    except (UnicodeDecodeError, AttributeError):
        return None
    parts = text.split(".")
    if len(parts) != 3:
        return None
    try:
        salt, nonce, sealed = (base64.b64decode(p, validate=True)
                                for p in parts)
    except (ValueError, binascii.Error):
        return None
    if len(sealed) <= 16:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
    except ImportError:
        return None
    for password in _GENERIC_PASSWORDS:
        key = hashlib.pbkdf2_hmac("sha256", password, salt, 1000, 16)
        try:
            plain = AESGCM(key).decrypt(nonce, sealed, None)
        except InvalidTag:
            continue
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return None


_ENTRY_RE = re.compile(
    r'<entry\s+key\s*=\s*["\'](?P<key>[^"\']+)["\']\s*'
    r'(?:>(?P<value>.*?)</entry\s*>|/>)',
    flags=re.IGNORECASE | re.DOTALL)


def _render_text(text):
    text = text.strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    entries = [{"key": m.group("key"), "value": m.group("value") or ""}
               for m in _ENTRY_RE.finditer(text)]
    if entries:
        return {"entries": entries, "raw_xml": text}
    return {"raw_text": text}


def _render_plain(plain):
    if isinstance(plain, bytes):
        try:
            text = plain.decode("utf-8")
        except UnicodeDecodeError:
            return {"raw_base64": base64.b64encode(plain).decode()}
    else:
        text = plain
    inner = _generic_aes_open(text.encode())
    if inner is not None:
        return _render_text(inner)
    return _render_text(text)


def _leaves(obj):
    if isinstance(obj, dict):
        return sum(_leaves(v) for v in obj.values()) or 1
    if isinstance(obj, list):
        return sum(_leaves(v) for v in obj) or 1
    return 1


def decode(raw):
    """Decode a .skvoid/.sksrv file (SRV3 wrapper or legacy generic)."""
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise FreeAcessDecodeError("empty input")
    raw = bytes(raw)
    if raw[:4] == MAGIC:
        plain = open_srv3(raw)
        if plain is None:
            # Honest partial: wrapper recognized, identity pair not yet
            # pinned by a real sample; every config field stays sealed.
            return {
                "application": "Free Acess",
                "format": "SRV3",
                "decryptionStatus": {
                    "complete": False,
                    "sealedFields": 1,
                    "locations": ["srv3.payload"],
                    "reason": "SRV3 identity pair not verified yet; "
                              "real exported sample missing",
                },
            }
        doc = _render_plain(plain)
        doc = {"application": "Free Acess", "format": "SRV3",
               "config": doc}
        doc["decryptionStatus"] = {"complete": True, "sealedFields": 0,
                                   "locations": []}
        return doc
    inner = _generic_aes_open(raw)
    if inner is None:
        raise FreeAcessDecodeError("not SRV3 and not generic .skvoid/.sksrv")
    doc = {"application": "Free Acess", "format": "generic-aes",
           "config": _render_text(inner)}
    doc["decryptionStatus"] = {"complete": True, "sealedFields": 0,
                               "locations": []}
    return doc


# Fixed synthetic android id for the server's own device_key (never
# any user's phone id); must match free-acess-protocol.mjs.
_SYNTHETIC_ANDROID_ID = "0123456789abcdef"


def device_key():
    """VOIDPRO V2 device_key1 for the synthetic server identity."""
    material = ("VOIDPRO_ONLINE_DEVICE_KEY_1_V2|" + _PACKAGE + "|"
                + _SYNTHETIC_ANDROID_ID + "|" + _CERT_SHA256)
    return hashlib.sha256(material.encode()).hexdigest()


def _open_secure_main(payload):
    """Decrypt one secure-main envelope to its plaintext document."""
    if isinstance(payload, (bytes, bytearray)):
        payload = bytes(payload).decode("utf-8-sig")
    if isinstance(payload, str):
        try:
            envelope = json.loads(payload)
        except ValueError:
            raise FreeAcessDecodeError("secure-main reply is not JSON")
    else:
        envelope = payload
    if not isinstance(envelope, dict) or envelope.get("ok") is not True \
            or envelope.get("v") != 2 \
            or envelope.get("alg") != "AES-256-GCM":
        # Invalid/revoked key ({ok:false}, HTTP 404 upstream) or a
        # changed protocol: fail honestly, never an empty catalog.
        raise FreeAcessDecodeError("secure-main envelope rejected")
    try:
        iv = base64.b64decode(envelope["iv"], validate=True)
        data = base64.b64decode(envelope["data"], validate=True)
        tag = base64.b64decode(envelope["tag"], validate=True)
    except (KeyError, TypeError, ValueError, binascii.Error):
        raise FreeAcessDecodeError("secure-main envelope malformed")
    if len(iv) != 12 or len(tag) != 16 or not data:
        raise FreeAcessDecodeError("secure-main envelope malformed")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.exceptions import InvalidTag
    except ImportError:
        raise FreeAcessDecodeError("cryptography unavailable")
    key = hashlib.sha256(
        ("VOIDPRO_REMOTE_MAIN_JSON_AES_V2|" + device_key()).encode()
    ).digest()
    try:
        plain = AESGCM(key).decrypt(iv, data + tag, None)
    except InvalidTag:
        raise FreeAcessDecodeError("secure-main authentication failed")
    try:
        doc = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise FreeAcessDecodeError("secure-main plaintext is not JSON")
    if not isinstance(doc, dict) or not isinstance(doc.get("groups"), list):
        raise FreeAcessDecodeError("secure-main plaintext has no groups")
    return doc


def _settings_leaves(obj):
    if isinstance(obj, dict):
        pairs = [_settings_leaves(v) for v in obj.values()]
    elif isinstance(obj, list):
        pairs = [_settings_leaves(v) for v in obj]
    else:
        return 1, 1 if obj else 0
    return (sum(p[0] for p in pairs) or 1, sum(p[1] for p in pairs))


# Presentation-only profile fields dropped from the result JSON
# (layout HTML is not config data; download/ad surface stays out).
_PROFILE_DROP = ("customLayoutHtml", "hasCustomLayout")
_DOC_KEEP = ("title", "secureVersion", "selectedGroupId",
             "selectedProfileId", "serverTime")


def decode_catalog(payload=None):
    """Decode the live secure-main catalog envelope (broker payload).

    Returns (document, stats) like the other supplied catalogs.
    cachedSettingsJson is parsed per profile; every settings field
    ships in clear. A non-empty cachedConfigBase64 device-bound blob
    or an unparseable cachedSettingsJson counts sealed (honest
    partial), never silently dropped or presented complete.
    """
    if payload is None:
        raise FreeAcessDecodeError("secure-main payload required")
    plain = _open_secure_main(payload)
    groups, profiles, leaves, nonempty = [], 0, 0, 0
    sealed, locations = 0, []
    for gi, group in enumerate(plain["groups"]):
        if not isinstance(group, dict) \
                or not isinstance(group.get("profiles"), list):
            raise FreeAcessDecodeError("secure-main group malformed")
        out_profiles = []
        for pi, profile in enumerate(group["profiles"]):
            if not isinstance(profile, dict):
                raise FreeAcessDecodeError("secure-main profile malformed")
            profiles += 1
            entry = {k: v for k, v in profile.items()
                     if k not in _PROFILE_DROP
                     and k not in ("cachedSettingsJson",
                                   "cachedConfigBase64")}
            raw_settings = profile.get("cachedSettingsJson")
            settings = None
            if isinstance(raw_settings, str) and raw_settings.strip():
                try:
                    settings = json.loads(raw_settings)
                except ValueError:
                    settings = None
            elif isinstance(raw_settings, dict):
                settings = raw_settings
            if isinstance(settings, dict):
                entry["settings"] = settings
                count, filled = _settings_leaves(settings)
                leaves += count
                nonempty += filled
            elif raw_settings:
                entry["cachedSettingsJson"] = raw_settings
                sealed += 1
                locations.append(
                    f"groups[{gi}].profiles[{pi}].cachedSettingsJson")
            blob = profile.get("cachedConfigBase64")
            if blob:
                entry["cachedConfigBase64"] = blob
                sealed += 1
                locations.append(
                    f"groups[{gi}].profiles[{pi}].cachedConfigBase64")
            out_profiles.append(entry)
        groups.append({k: v for k, v in group.items() if k != "profiles"}
                      | {"profiles": out_profiles})
    doc = {"application": "Free Acess"}
    for key in _DOC_KEEP:
        if key in plain:
            doc[key] = plain[key]
    doc["groups"] = groups
    doc["decryptionStatus"] = {
        "complete": sealed == 0,
        "sealedFields": sealed,
        "locations": locations,
    }
    stats = {"servers": profiles, "groups": len(groups),
             "leaves": leaves, "nonempty": nonempty, "sealed": sealed}
    return doc, stats


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("file")
    parser.add_argument("-o", "--output")
    args = parser.parse_args(argv)
    with open(args.file, "rb") as fh:
        doc = decode(fh.read())
    text = json.dumps(doc, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
