"""1FTunnel 0.6.99-0.7.26: authenticated 1FT1 envelopes and complete CFG1 documents.

CFG1 v1-v8 (v6 adds the SlowDNS section; v7 is SlowDNS with a non-SSH type;
v8 adds the XRAY_HEADERS inject mode, ordinal 6). v7/v8 keep the exact v6
binary layout; same KDF/ROOT_KEY/labels as 1FTunnel.py.
The server worker (file_decoder.py) uses this codec, so it must accept every
payload version the app can export.

Build 151 adds the compact short link 1ftunnel://c/<base62>, QR texts
1FTC:<base45> / 1FTNL:<base45>, and Server-security sealed credentials
(1FTSEAL1: in the credential field; server+device unlock only, reported
partial-honest). CFG1 stays v1-v8.

Offline reader reconstructed from liboneftunnel-security.so and u2.f. No network,
Android environment emulation, password search, or execution of profile values.
"""
from __future__ import annotations

import base64
import binascii
import json
import hmac
import re
import struct

from Crypto.Cipher import AES

PREFIXES = ("1FTnl.", "1FT1.", "1ftunnel://1FTnl/", "1ftunnel://1FT1/")
ROOT_KEY = bytes.fromhex("9e4f569a0a6cfd2da000b9de35ffe74a4e605c3eaecbdf477a13d709da233971")
ROOT_KEY_SLOT2 = bytes.fromhex("ef34ba9ccbe92c6d7f60b9a2e0c3fa5a4b800e046c751c268ebd18898487bdc1")
PACKAGE = "com.oneftunnel.app"
SIGNATURE_CANDIDATES = (
    "d5d6665868244981a7ce3e9ea543610af83ed3b9c00322f0a7ffed88d327d589",
    "0c7718166c0b60cb09229dfc5f8c02f2567ea41fb75f7c7b792111c65dfaf937",
)
SIGNATURES = frozenset(SIGNATURE_CANDIDATES)
TYPES = ("SSH", "VMESS", "VLESS", "TROJAN")
SLOWDNS_RECORD_TYPES = ("AUTO", "TXT", "NULL", "NS", "CNAME", "MX", "SRV",
                        "A", "AAAA")


class DecodeError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def require(condition: bool, code: str = "INVALID_FORMAT") -> None:
    if not condition:
        raise DecodeError(code)


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, size: int) -> bytes:
        require(0 <= size <= len(self.data) - self.pos)
        out = self.data[self.pos:self.pos + size]
        self.pos += size
        return out

    def number(self, fmt: str) -> int:
        return struct.unpack(">" + fmt, self.take(struct.calcsize(fmt)))[0]

    def boolean(self) -> bool:
        n = self.number("B")
        require(n in (0, 1))
        return bool(n)

    def choice(self, names: tuple[str, ...]) -> str:
        n = self.number("B")
        require(n < len(names))
        return names[n]

    def string(self, *, nullable: bool = False, short: bool = False) -> str | None:
        size = self.number("H" if short else "i")
        if nullable and size == -1:
            return None
        require(0 <= size <= 2 * 1024 * 1024)
        try:
            return self.take(size).decode("utf-8")
        except UnicodeError as error:
            raise DecodeError("INVALID_FORMAT") from error

    def end(self) -> None:
        require(self.pos == len(self.data))


def unwrap(data: bytes | str) -> bytes:
    if isinstance(data, bytes) and data.startswith(b"1FT1") and not data.startswith(b"1FT1."):
        require(len(data) <= 5 * 1024 * 1024)
        return data
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        require(isinstance(text, str))
        text = text.strip()
        prefix = next((p for p in PREFIXES if text.startswith(p)), None)
        require(prefix is not None)
        encoded = text[len(prefix):]
        require(0 < len(encoded) <= 393216)
        require(re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", encoded) is not None)
        if "=" in encoded:
            require(len(encoded) % 4 == 0)
        raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        # Reject ignored padding bits and noncanonical lengths.
        require(base64.urlsafe_b64encode(raw).rstrip(b"=").decode() == encoded.rstrip("="))
        return b"1FT1" + raw
    except (UnicodeError, binascii.Error) as error:
        raise DecodeError("INVALID_FORMAT") from error


def parse_aad(data: bytes, outer_version: int) -> dict:
    r = Reader(data)
    version = r.number("B")
    require(version == outer_version and version in (1, 2, 3, 4, 5))
    out = {"version": version, "package": r.string(short=True),
           "signatureSha256": r.string(short=True), "configVersion": r.number("I")}
    require(out["configVersion"] > 0)
    out.update(keySlot=0, minimumAppBuild=None, createdAt=None)
    if version >= 2:
        out.update(keySlot=r.number("I"), minimumAppBuild=r.number("q"), createdAt=r.number("q"))
        require(out["keySlot"] in (0, 1, 2) and out["minimumAppBuild"] >= 0 and out["createdAt"] >= 0)
    out["expiredAt"] = r.number("q")
    require(out["expiredAt"] >= -1)
    out["configType"] = r.choice(TYPES)
    out["lockMode"] = r.number("B")
    require(out["lockMode"] in (0, 1, 2))
    out["blockRoot"] = r.boolean() if version >= 3 else False
    r.end()
    require(out["package"] == PACKAGE and out["signatureSha256"] in SIGNATURES, "UNSUPPORTED_IDENTITY")
    return out


def derive_key(version: int, salt: bytes, aad: bytes, password: str | None = None, key_slot: int = 1) -> bytes:
    require(version in (1, 2, 3, 4, 5) and len(salt) == 16 and key_slot in (0, 1, 2))
    label = b"v1" if version == 1 else b"v2"
    ikm = ROOT_KEY_SLOT2 if key_slot == 2 else ROOT_KEY
    if password:
        require(isinstance(password, str), "INVALID_PASSWORD")
        # JNI GetStringChars exposes UTF-16 code units; preserve surrogate pairs.
        encoded = password.encode("utf-16-be", errors="surrogatepass")
        require(len(encoded) <= 8192, "INVALID_PASSWORD")
        ikm = hmac.digest(ikm, b"1FT1 password " + label + encoded, "sha256")
    prk = hmac.digest(salt, ikm, "sha256")
    return hmac.digest(prk, b"1FT1 HKDF AES-256-GCM " + label + aad + b"\x01", "sha256")


def parse_config(data: bytes) -> dict:
    r = Reader(data)
    require(r.take(4) == b"CFG1")
    version = r.number("B")
    require(version in range(1, 9), "UNSUPPORTED_PAYLOAD_VERSION")
    out = {"payloadVersion": version, "id": r.string(), "name": r.string(),
           "createdAt": r.number("q"), "message": r.string(nullable=True)}
    require(bool(out["id"]) and bool(out["name"]))
    mask = r.number("i") if version >= 2 else -1
    require(-1 <= mask <= 511)
    out["fieldLockMask"] = None if mask == -1 else mask
    out["ssh"] = ({"host": r.string(), "port": r.number("i"), "username": r.string(),
                   "password": r.string()} if r.boolean() else None)
    out["inject"] = ({"mode": r.choice(("DIRECT", "SSH_PAYLOAD", "PROXY", "PROXY_SNI", "WILDCARD",
                                      "SLOWDNS", "XRAY_HEADERS")),
                      "payload": r.string(nullable=True), "proxyHost": r.string(nullable=True),
                      "proxyPort": r.number("i"), "sni": r.string(nullable=True),
                      "wildcardHost": r.string(nullable=True)} if r.boolean() else None)
    if out["inject"] is not None and out["inject"]["proxyPort"] == -1:
        out["inject"]["proxyPort"] = None
    out["dns"] = ({"primary": r.string(), "secondary": r.string()} if r.boolean() else None)
    xray = None
    if r.boolean():
        xray = {"protocol": r.choice(TYPES[1:]), "host": r.string(), "port": r.number("i"),
                "uuid": r.string(nullable=True), "password": r.string(nullable=True),
                "security": r.choice(("TLS", "NONE", "REALITY")),
                "network": r.choice(("WS", "GRPC", "RAW", "XHTTP", "HTTPUPGRADE"))}
        for key in ("path", "serviceName", "sni", "hostHeader", "wildcardHost"):
            xray[key] = r.string(nullable=True)
        xray["allowInsecure"] = r.boolean() if version >= 3 else False
        xray["alpn"] = r.string(nullable=True) if version >= 3 else None
        for key in ("flow", "fingerprint", "realityPublicKey", "shortId", "spiderX"):
            xray[key] = r.string(nullable=True) if version >= 4 else None
        xray["mode"] = r.string(nullable=True) if version >= 5 else None
    out["xray"] = xray
    if version >= 6:
        # Only v6+ files carry the SlowDNS section. The key is emitted only
        # for v6+ on purpose: v1-v5 outputs keep the exact JSON contract
        # pinned by tests/golden/oneftunnel_vectors.json (no "slowDns" key).
        slow_dns = None
        if r.boolean():
            slow_dns = {"resolver": r.string(), "nameserver": r.string(),
                        "publicKey": r.string(),
                        "recordType": r.choice(SLOWDNS_RECORD_TYPES)}
        out["slowDns"] = slow_dns
    r.end()
    return out


def decode_1ft1(data: bytes | str, *, password: str | None = None) -> dict:
    require(password is None or isinstance(password, str), "INVALID_PASSWORD")
    raw = unwrap(data)
    r = Reader(raw)
    require(r.take(4) == b"1FT1")
    version = r.number("B")
    require(version in (1, 2, 3, 4, 5), "UNSUPPORTED_VERSION")
    require(r.take(3) == b"\x01\x01\x00")
    salt, nonce = r.take(16), r.take(12)
    aad_len, cipher_len = r.number("I"), r.number("I")
    require(aad_len <= 1024 and 16 <= cipher_len <= 4 * 1024 * 1024 + 16)
    aad, ciphertext = r.take(aad_len), r.take(cipher_len)
    r.end()
    metadata = parse_aad(aad, version)
    if metadata["lockMode"] == 2 and not password:
        raise DecodeError("PASSWORD_REQUIRED")
    key = derive_key(version, salt, aad, password if metadata["lockMode"] == 2 else None, metadata["keySlot"])
    try:
        aes = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
        aes.update(aad)
        plaintext = aes.decrypt_and_verify(ciphertext[:-16], ciphertext[-16:])
    except ValueError as error:
        raise DecodeError("AUTH_FAILED") from error
    config = parse_config(plaintext)
    require(metadata["createdAt"] is None or metadata["createdAt"] == config["createdAt"])
    section = config["ssh"] if metadata["configType"] == "SSH" else config["xray"]
    require(section is not None)
    if metadata["configType"] != "SSH":
        require(section["protocol"] == metadata["configType"])
    metadata.update(authenticated=True, algorithm="AES-256-GCM", kdf="HKDF-SHA256")
    return _apply_seal({"application": "1FTunnel", "format": "1FT1",
                        "metadata": metadata, "config": config,
                        "isPartial": False})


def _b64url_decode(text: str) -> bytes:
    require(isinstance(text, str) and 0 < len(text) <= 600000)
    require(re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", text) is not None)
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4),
                                altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as error:
        raise DecodeError("INVALID_FORMAT") from error


# ------------------------------------------------- 0.7.25: compact / QR / seal
# Build 151 share link is 1ftunnel://c/<base62>: the 1FT1 envelope with the
# package/signature strings and fixed header bytes stripped (x3/o in the
# APK). QR codes carry the same compact bytes as 1FTC:<base45> or the full
# envelope body as 1FTNL:<base45>. "Server security" seals the credential
# field as 1FTSEAL1:<b64url JSON {v,id,api,iv,ct}> (AES-256-GCM, AAD
# "1FTSEAL1|<id>"); the random AES key is registered with the config's own
# server (/vps/seal/register) and only released wrapped to the device
# AndroidKeyStore RSA key (/vps/seal/unlock), so it cannot be opened
# offline: it is reported partial-honest, never as a complete decode.
PREFIX_COMPACT = "1ftunnel://c/"
PREFIX_QR_COMPACT = "1FTC:"
PREFIX_QR_FULL = "1FTNL:"
PREFIX_SEAL = "1FTSEAL1:"
_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


def _normalize_fullwidth(text: str) -> str:
    return "".join(chr(ord(c) - 0xFEE0) if 0xFF01 <= ord(c) <= 0xFF5E else c
                   for c in text)


def _b62_chars(count: int) -> int:
    chars, power = 0, 1
    while power < 256 ** count:
        power *= 62
        chars += 1
    return chars


def _b62_decode(text: str, total: int) -> bytes:
    out, pos, remaining = bytearray(), 0, total
    while remaining > 0:
        count = min(32, remaining)
        width = _b62_chars(count)
        part = text[pos:pos + width]
        require(len(part) == width)
        value = 0
        for char in part:
            digit = _B62.find(char)
            require(digit >= 0)
            value = value * 62 + digit
        require(value < 256 ** count)
        out += value.to_bytes(count, "big")
        pos += width
        remaining -= count
    require(pos == len(text))
    return bytes(out)


def _read_varint(data: bytes, pos: int):
    value, shift = 0, 0
    while True:
        require(pos < len(data) and shift <= 56)
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            require(byte != 0 or shift == 0)  # canonical, as in the app
            return value, pos
        shift += 7


def _compact_envelopes(compact: bytes):
    require(51 <= len(compact) <= 294913)
    version = compact[0]
    require(3 <= version <= 5, "UNSUPPORTED_VERSION")
    total, pos = _read_varint(compact, 1)
    require(total <= 294912 and pos + total == len(compact))
    body = compact[pos:]
    flags = body[0]
    require(flags & 0xC0 == 0 and (flags >> 4) <= 3 and (flags & 3) <= 2)
    cursor = 1
    fields = []
    for _ in range(4):
        value, cursor = _read_varint(body, cursor)
        fields.append(value)
    config_version, key_slot, minimum_build, created_at = fields
    require(config_version <= 0xFFFFFFFF and key_slot <= 0xFFFFFFFF)
    expired_at = -1
    if flags & 8:
        expired_at, cursor = _read_varint(body, cursor)
    require(len(body) - cursor >= 16 + 12 + 16)
    salt = body[cursor:cursor + 16]
    nonce = body[cursor + 16:cursor + 28]
    ciphertext = body[cursor + 28:]
    lock_mode_value = flags & 3
    envelopes = []
    for signature in SIGNATURE_CANDIDATES:
        package = PACKAGE.encode()
        sig = signature.encode()
        aad = (bytes([version]) + struct.pack(">H", len(package)) + package
               + struct.pack(">H", len(sig)) + sig
               + struct.pack(">IIqqqBBB", config_version, key_slot,
                             minimum_build, created_at, expired_at,
                             flags >> 4, lock_mode_value,
                             1 if flags & 4 else 0))
        envelopes.append(b"1FT1" + bytes([version, 1, 1, 0]) + salt + nonce
                         + struct.pack(">II", len(aad), len(ciphertext))
                         + aad + ciphertext)
    return envelopes, lock_mode_value


def _decode_compact_bytes(compact: bytes, *, password=None) -> dict:
    envelopes, lock_mode_value = _compact_envelopes(compact)
    if lock_mode_value == 2 and not password:
        raise DecodeError("PASSWORD_REQUIRED")
    last = None
    for envelope in envelopes:
        try:
            result = decode_1ft1(envelope, password=password)
        except DecodeError as error:
            if error.code != "AUTH_FAILED":
                raise
            last = error
            continue
        result["metadata"]["transport"] = "compact"
        return result
    raise last or DecodeError("AUTH_FAILED")


def decode_compact_link(data, *, password=None) -> dict:
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    require(isinstance(text, str))
    text = _normalize_fullwidth(text.strip())
    index = text.find(PREFIX_COMPACT)
    require(index >= 0)
    encoded = text[index + len(PREFIX_COMPACT):].strip()
    require(len(encoded) >= 43)
    head = _b62_decode(encoded[:43], 32)
    require(3 <= head[0] <= 5, "UNSUPPORTED_VERSION")
    total, pos = _read_varint(head, 1)
    compact_len = pos + total
    require(51 <= compact_len <= 294913)
    width = sum(_b62_chars(min(32, compact_len - i))
                 for i in range(0, compact_len, 32))
    require(len(encoded) == width)
    return _decode_compact_bytes(_b62_decode(encoded, compact_len),
                                  password=password)


def _b45_decode(text: str) -> bytes:
    require(len(text) % 3 != 1 and 0 < len(text) <= 600000)
    out = bytearray()
    for index in range(0, len(text), 3):
        part = text[index:index + 3]
        values = [_B45.find(char) for char in part]
        require(all(value >= 0 for value in values))
        if len(part) == 3:
            value = values[0] + 45 * values[1] + 2025 * values[2]
            require(value <= 65535)
            out += value.to_bytes(2, "big")
        else:
            value = values[0] + 45 * values[1]
            require(value <= 255)
            out.append(value)
    return bytes(out)


def decode_qr_text(data, *, password=None) -> dict:
    text = data.decode("utf-8") if isinstance(data, bytes) else data
    require(isinstance(text, str))
    text = text.strip()
    if text.startswith(PREFIX_QR_COMPACT):
        result = _decode_compact_bytes(
            _b45_decode(text[len(PREFIX_QR_COMPACT):]), password=password)
        result["metadata"]["transport"] = "qr-compact"
        return result
    require(text.startswith(PREFIX_QR_FULL))
    result = decode_1ft1(b"1FT1" + _b45_decode(text[len(PREFIX_QR_FULL):]),
                         password=password)
    result["metadata"]["transport"] = "qr-full"
    return result


def _seal_info(config) -> dict | None:
    if not isinstance(config, dict):
        return None
    candidates = []
    ssh = config.get("ssh")
    if isinstance(ssh, dict):
        candidates.append(("ssh.password", ssh.get("password")))
    xray = config.get("xray")
    if isinstance(xray, dict):
        candidates.append(("xray.uuid", xray.get("uuid")))
        candidates.append(("xray.password", xray.get("password")))
    for field, value in candidates:
        if isinstance(value, str) and value.startswith(PREFIX_SEAL):
            info = {"sealed": True, "field": field,
                    "unlock": "server+device"}
            try:
                envelope = json.loads(_b64url_decode(
                    value[len(PREFIX_SEAL):]).decode("utf-8"))
            except Exception:
                envelope = None
            if isinstance(envelope, dict):
                if envelope.get("v") in (1, 2):
                    info["version"] = envelope["v"]
                if envelope.get("v") == 2 or "m" in envelope:
                    # Seal v2: real host/path/SNI/payload are hidden and
                    # the visible values are fake; never present them as
                    # real. Hidden group stays sealed offline.
                    info["hiddenFieldsSealed"] = True
                    info["visibleFieldsMayBeFake"] = True
                if isinstance(envelope.get("id"), str) and re.fullmatch(
                        r"[0-9a-f]{32}", envelope["id"]):
                    info["id"] = envelope["id"]
                if isinstance(envelope.get("api"), str) and \
                        envelope["api"].startswith("https://"):
                    info["api"] = envelope["api"]
            return info
    return None


def _apply_seal(result: dict) -> dict:
    seal = _seal_info(result.get("config"))
    if seal is not None:
        result["isPartial"] = True
        result["serverSecurity"] = seal
        result["warnings"] = ["SERVER_SECURITY_SEALED_CREDENTIALS"] + (
            ["SERVER_SECURITY_HIDDEN_FIELDS_FAKE_VALUES"]
            if seal.get("hiddenFieldsSealed") else [])
        result["decryptionStatus"] = {"complete": False, "sealedFields": 1}
    return result


def decode(data: bytes | str, *, password: str | None = None) -> dict:
    """1FT1 envelope/text plus 151 compact short link and QR texts."""
    if isinstance(data, bytes) and data.startswith(b"1FT1") \
            and not data.startswith(b"1FT1."):
        return decode_1ft1(data, password=password)
    try:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
    except UnicodeError as error:
        raise DecodeError("INVALID_FORMAT") from error
    require(isinstance(text, str))
    stripped = _normalize_fullwidth(text.strip())
    if PREFIX_COMPACT in stripped:
        return decode_compact_link(stripped, password=password)
    if stripped.startswith((PREFIX_QR_COMPACT, PREFIX_QR_FULL)):
        return decode_qr_text(stripped, password=password)
    if stripped.startswith("{"):
        try:
            backup = json.loads(stripped)
        except json.JSONDecodeError as error:
            raise DecodeError("INVALID_FORMAT") from error
        if isinstance(backup, dict) and backup.get("format") == \
                "1ftunnel-config-backup" and backup.get("version") == 1 \
                and isinstance(backup.get("entries"), list) \
                and 0 < len(backup["entries"]) <= 2000:
            entries = [decode(entry, password=password)
                       for entry in backup["entries"]]
            return {"application": "1FTunnel",
                    "format": "1ftunnel-config-backup",
                    "createdAt": backup.get("createdAt"),
                    "entries": entries,
                    "isPartial": any(e.get("isPartial") for e in entries)}
        raise DecodeError("INVALID_FORMAT")
    return decode_1ft1(data, password=password)
