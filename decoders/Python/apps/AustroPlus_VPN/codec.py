"""AustroPlus VPN 20.0.0: APVC v2 / legacy .aro profiles and XXTEA/XOR catalogs.

Catalog (build 20, verified live 2026-12-18): Base64 -> standard XXTEA
(little-endian, delta 0x9E3779B9, 4-byte length trailer, key
"AustroPlusVPN_GenPass@2244") -> JSON {version, Servers, Tweaks, ...}.
Protected server/tweak fields are Base64 + repeating 6-byte XOR ("BaseZh"),
including the build-20 ovpn_server/ovpn_user/ovpn_pass/ovpn_cert fields.
Download APIs (url_updater/app_update_url/card_redirect_link) and ad IDs
(banner/interst/reward/reward_interst/app_open) are removed from the result;
only decrypted catalog data is returned.

.aro profiles, three envelopes distinguished by content, never by retrying a
failed GCM tag across formats with the same shape:
  v2 (build 20, dc0): Base64("APVC" || 0x02 || nonce12 || AES-256-GCM ||
      tag16), header as AAD, fixed 32-byte key from dc0. CONFIG string
      fields CFGMessage/MyPass/xSaved*/UDPServer/UDPObfs/UDPAuth are
      fa3-encrypted: Base64(salt16 || nonce12 || AES-256-GCM || tag16),
      key = HKDF-style HMAC-SHA256 chain over the app signing-cert SHA-256
      hex (allowlist in ci1.c) with info "app-data-encryption-v1".
      Server stays double-Base64 JSON text with Base64/XOR string fields.
  v15 (15.0.1): Base64(nonce12 || AES-256-GCM || tag16), key
      "AustroPlusVPN-File-Secret-KeyY-!", CONFIG fields double-Base64.
  v13 (13.0.1): same envelope, key "AustroPlus-VPN-File-Secret-Key-!",
      legacy CONFIG/Server field names, double-Base64.
The historical byte+18 .aro envelope is NOT handled here; the cloud engine
dispatches it to its frozen reader before this codec.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
from pathlib import Path
import sys

# Reuse the unchanged standard-XXTEA primitive, with this APK's verified key.
try:
    from decoders.Python import ec
except ModuleNotFoundError:
    root = next((p for p in Path(__file__).resolve().parents
                 if (p / "decoders/Python/ec.py").is_file()), None)
    if root is not None:
        sys.path.insert(0, str(root))
        from decoders.Python import ec
    else:
        import ec

MAX_BYTES = 8 * 1024 * 1024
MAX_PROFILE_BYTES = 5 * 1024 * 1024
MAX_DEPTH = 64
# Build-20 dc0 fixed key (32 bytes) and magic/version header (AAD).
PROFILE_V2_MAGIC = b"APVC"
PROFILE_V2_VERSION = 2
PROFILE_V2_KEY = bytes([
    33, 69, 99, 18, 55, 86, 113, 9, 50, 97, 68, 40, 25, 115, 82, 54,
    17, 100, 37, 71, 88, 49, 114, 22, 67, 41, 103, 20, 85, 56, 38, 113,
])
# fa3 field encryption: signing-cert SHA-256 hex allowlist (ci1.c). The
# exporter uses whichever cert the installed app is signed with; both are
# tried and the GCM tag decides.
FIELD_CERT_SHA256 = (
    "4aed6781f954a30c2a9aee24328094ba3470c4f768566f768885cd78fb05b839",
    "84f5332115ade1f014c654d0069dfd484c8c5e3cd2fd394323a18011ae679aea",
)
FIELD_INFO = b"app-data-encryption-v1"
PROFILE_KEY_V15 = b"AustroPlusVPN-File-Secret-KeyY-!"
PROFILE_KEY_V13 = b"AustroPlus-VPN-File-Secret-Key-!"
CATALOG_KEY = b"AustroPlusVPN_GenPass@2244"
XOR_KEY = b"BaseZh"

# Catalog top-level keys that are download APIs / ad IDs, not catalog data.
CATALOG_STRIPPED_KEYS = frozenset({
    "url_updater", "app_update_url", "card_redirect_link",
    "banner_id", "interst_id", "reward_id", "reward_interst_id", "app_open_id",
})

# CONFIG fields fa3-encrypted in build 20 (ExportActivity.O).
FIELD_ENCRYPTED_FIELDS = frozenset({
    "CFGMessage", "MyPass",
    "xSavedPayload", "xSavedSNI", "xSavedProxy", "xSavedDNS",
    "xSavedV2ray", "xSavedV2raySni",
    "UDPServer", "UDPObfs", "UDPAuth",
})
# CONFIG fields double-Base64 in build 15 (and v13 legacy names).
PROFILE_FIELDS = frozenset({
    "CFGMessage", "MyPass",
    "xSavedPayload", "xSavedSNI", "xSavedProxy", "xSavedDNS",
    "xSavedV2ray", "xSavedV2raySni",
    "UDPServer", "UDPObfs", "UDPAuth",
    "Payload", "SNIHost", "BUGHost", "DNSHost", "V2RAYLink",
    "UDPIP", "ProxySet",
})
# Plain in v15/v20, double-Base64 in v13: try decode, keep plain on failure.
PLAIN_OR_ENCODED_FIELDS = frozenset({
    "file.appVersionCode", "xSavedProxyPort", "UDPPorts", "UDPDow", "UDPUpl",
})
SERVER_FIELDS = frozenset({
    "SSHHost", "WebServer", "PublicKey", "NameServer", "Username", "Password",
    "DNSUsername", "DNSPassword", "WebUser", "WebPass",
})
TWEAK_FIELDS = frozenset({"ProxyHost", "Payload", "Bug", "Sni", "DNSHost"})
CATALOG15_SERVER_FIELDS = frozenset({
    "server_host", "username", "password", "udp_host", "udp_obf", "udp_auth",
    "dns_pubkey", "name_server", "dns_user", "dns_pass", "v2uuid", "v2_host", "v2path",
    "cf_server", "cf_user", "cf_pass", "ws_host", "ws_user", "ws_pass", "wireguard",
    # build 20 OpenVPN fields (ovpn_port stays plain, like the other ports)
    "ovpn_server", "ovpn_user", "ovpn_pass", "ovpn_cert",
})
CATALOG15_TWEAK_FIELDS = frozenset({
    "proxy_host", "custom_payload", "custom_bug", "custom_sni", "custom_dns", "custom_v2_sni", "custom_v2ray",
})
# Server inner XOR fields: build-15/20 snake_case plus v13 CamelCase.
SERVER_XOR_FIELDS = CATALOG15_SERVER_FIELDS | SERVER_FIELDS


class DecodeError(ValueError):
    """Sanitized failure: no input, credentials or provider response in messages."""


def _base64(value: str, *, empty=False) -> bytes:
    try:
        if not isinstance(value, str):
            raise ValueError
        compact = "".join(value.split()).encode("ascii")
        if not compact and empty:
            return b""
        if not compact or len(compact) % 4 == 1:
            raise ValueError
        return base64.b64decode(compact + b"=" * (-len(compact) % 4), validate=True)
    except (ValueError, UnicodeError) as exc:
        raise DecodeError("Base64 inválido.") from exc


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DecodeError("JSON con claves duplicadas.")
        result[key] = value
    return result


def _reject_constant(_value):
    raise DecodeError("JSON con números no finitos.")


def _validate(value, depth=0):
    if depth > MAX_DEPTH:
        raise DecodeError("Profundidad JSON superior a 64.")
    if isinstance(value, dict):
        for key, item in value.items():
            key.encode("utf-8")
            _validate(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _validate(item, depth + 1)
    elif isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, float) and not math.isfinite(value):
        raise DecodeError("Número fuera del rango JSON.")


def _json(text: str) -> dict:
    obj = json.loads(text, object_pairs_hook=_unique, parse_constant=_reject_constant)
    if not isinstance(obj, dict) or not obj:
        raise DecodeError("Se esperaba un objeto JSON no vacío.")
    _validate(obj)
    return obj


def _input(data: bytes, limit=MAX_BYTES) -> str:
    if not isinstance(data, bytes) or not data or len(data) > limit:
        raise DecodeError("Entrada vacía o superior al límite permitido.")
    return data.decode("utf-8-sig").strip()


def double_base64(value: str) -> str:
    """Two Android DEFAULT Base64 layers, including empty strings."""
    return _base64(_base64(value, empty=True).decode("ascii"), empty=True).decode("utf-8")


def xor_field(value: str) -> str:
    """Protected fields: Base64 then repeating six-byte XOR."""
    raw = _base64(value, empty=True)
    return bytes(byte ^ XOR_KEY[i % len(XOR_KEY)] for i, byte in enumerate(raw)).decode("utf-8")


def _fields(obj: dict, names, decode) -> dict:
    result = obj.copy()
    for key in names & obj.keys():
        if not isinstance(obj[key], str):
            raise DecodeError("Un campo codificado no contiene texto.")
        result[key] = decode(obj[key])
    return result


def _plain_or_encoded(value: str) -> str:
    try:
        return double_base64(value)
    except (DecodeError, ValueError, UnicodeError):
        return value


def _aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext_tag: bytes, aad: bytes | None = None) -> bytes:
    # Catalog-only use stays standard-library-only; AES is needed for files.
    from Crypto.Cipher import AES
    if len(ciphertext_tag) < 16:
        raise DecodeError("Sobre AES-GCM incompleto.")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    if aad is not None:
        cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(ciphertext_tag[:-16], ciphertext_tag[-16:])
    except ValueError as exc:
        raise DecodeError("Archivo incompatible o etiqueta AES-GCM inválida.") from exc


def _field_key(cert_hex: str, salt: bytes) -> bytes:
    """fa3.b: HMAC-SHA256 chain over SHA-256(cert hex), info as context."""
    digest = hashlib.sha256(cert_hex.encode("utf-8")).digest()
    prk = hmac.new(salt, digest, hashlib.sha256).digest()
    return hmac.new(prk, FIELD_INFO + b"\x01", hashlib.sha256).digest()


def field_decrypt(value: str) -> str:
    """fa3.a inverse: Base64(salt16 || nonce12 || AES-256-GCM || tag16)."""
    if not value:
        return value
    raw = _base64(value)
    if len(raw) < 44:
        raise DecodeError("Campo cifrado incompleto.")
    salt, nonce, body = raw[:16], raw[16:28], raw[28:]
    last = None
    for cert_hex in FIELD_CERT_SHA256:
        try:
            return _aes_gcm_decrypt(_field_key(cert_hex, salt), nonce, body).decode("utf-8")
        except (DecodeError, UnicodeError) as exc:
            last = exc
    raise DecodeError("Campo cifrado incompatible.") from last


def _decode_server(text: str) -> str:
    """Server: double-Base64 JSON text with XOR-encoded string fields.
    Kept as JSON text, like the original export stores it."""
    if not text:
        return text
    server = _fields(_json(double_base64(text)), SERVER_XOR_FIELDS, xor_field)
    return json.dumps(server, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def _profile_from_plaintext(text: str, *, v2: bool) -> dict:
    obj = _json(text)
    if not isinstance(obj.get("CONFIG"), dict) or not obj["CONFIG"]:
        raise DecodeError("El archivo no contiene CONFIG.")
    result = obj.copy()
    if v2:
        config = _fields(obj["CONFIG"], FIELD_ENCRYPTED_FIELDS, field_decrypt)
    else:
        config = _fields(obj["CONFIG"], PROFILE_FIELDS, double_base64)
        config = _fields(config, PLAIN_OR_ENCODED_FIELDS, _plain_or_encoded)
    if "Server" in config and not isinstance(config["Server"], str):
        raise DecodeError("Un campo codificado no contiene texto.")
    if config.get("Server"):
        config["Server"] = _decode_server(config["Server"])
    result["CONFIG"] = config
    _validate(result)
    return result


def decrypt_profile(text: str) -> str:
    """Decrypt the .aro envelope (v2 APVC, else v15/v13 legacy keys)."""
    raw = _base64(text)
    if raw[:4] == PROFILE_V2_MAGIC:
        if len(raw) < 33 or raw[4] != PROFILE_V2_VERSION:
            raise DecodeError("Versión de archivo no compatible.")
        plain = _aes_gcm_decrypt(PROFILE_V2_KEY, raw[5:17], raw[17:], aad=raw[:5])
        return plain.decode("utf-8")
    if len(raw) < 28:
        raise DecodeError("Sobre AES-GCM incompleto.")
    last = None
    for key in (PROFILE_KEY_V15, PROFILE_KEY_V13):
        try:
            return _aes_gcm_decrypt(key, raw[:12], raw[12:]).decode("utf-8")
        except (DecodeError, UnicodeError) as exc:
            last = exc
    raise DecodeError("Archivo incompatible o etiqueta AES-GCM inválida.") from last


def decode_profile(data: bytes) -> dict:
    try:
        text = _input(data, MAX_PROFILE_BYTES)
        raw = _base64(text)
        v2 = raw[:4] == PROFILE_V2_MAGIC
        return _profile_from_plaintext(decrypt_profile(text), v2=v2)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecodeError("Formato de archivo inválido o no compatible.") from exc


def decode_catalog(data: bytes) -> dict:
    try:
        raw = _base64(_input(data))
        plain = ec._decrypt_xxtea(raw, CATALOG_KEY)
        if plain is None:
            raise DecodeError("Bloques o longitud XXTEA inválidos.")
        obj = _json(plain.decode("utf-8"))
        if (not isinstance(obj.get("version"), str) or not obj["version"] or
                any(not isinstance(obj.get(k), list) for k in ("Servers", "Tweaks")) or
                not (obj["Servers"] or obj["Tweaks"]) or
                any(not isinstance(item, dict) or not (isinstance(item.get("Name"), str) or isinstance(item.get("name"), str))
                    for k in ("Servers", "Tweaks") for item in obj[k])):
            raise DecodeError("Estructura de catálogo incompatible.")
        result = {k: v for k, v in obj.items() if k not in CATALOG_STRIPPED_KEYS}
        result["Servers"] = [_fields(item, SERVER_FIELDS if isinstance(item.get("Name"), str) else CATALOG15_SERVER_FIELDS, xor_field) for item in obj["Servers"]]
        result["Tweaks"] = [_fields(item, TWEAK_FIELDS if isinstance(item.get("Name"), str) else CATALOG15_TWEAK_FIELDS, xor_field) for item in obj["Tweaks"]]
        _validate(result)
        return result
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecodeError("Formato de catálogo inválido o no compatible.") from exc


def render(value) -> str:
    text = json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise DecodeError("La salida supera 8 MiB.")
    return text
