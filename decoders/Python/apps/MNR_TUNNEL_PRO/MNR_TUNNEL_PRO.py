#!/usr/bin/env python3
"""MNR TUNNEL PRO 3.2 (com.mnrtunnel.udp, versionCode 36): catalog decoder.

Standalone Python 3.10+, standard library only. No APK needed at runtime.

Method verified against THIS APK (classes.dex, FileUtils.e /
FileUtils.NethWs3Dev / Ve.n / Ve.p / Ve.q, OpenVPNClient.onCreate /
onResume / onActivityResult, OpenVPNClientBase.extractZipConfig):

  * One envelope for everything ("hideJson" family): a string is
    shifted by +4669 twice per UTF-16 code unit, UTF-8 encoded,
    XXTEA-encrypted (delta 772515655, key bytes "4669", little-endian
    words, trailing length word, rounds = 6 + 52 // n_words -- NOT
    the 6 + 52 // (n + 1) variant; short fields only open with the
    app's own round count) and Base64-encoded. FileUtils.e is the
    inverse; FileUtils.NethWs3Dev re-hides a plain value.
  * Bundled catalog: assets/mtkConfig.zip -> mtk.hs, extracted to
    filesDir on first run and read by FileUtils.b, which applies
    FileUtils.e once to get the catalog JSON. Bundled Version 50.57,
    5 Servers, 4 HTTPNetworks + 4 SSLNetworks, 48/48 field
    envelopes open, 0 sealed.
  * Live catalog: OpenVPNClient.onResume starts checkUpdate with the
    hardcoded GET https://raw.githubusercontent.com/buttacuore2025/
    up/refs/heads/main/mnrprojson (same vendor repo as the sibling
    MNR TUNNEL PLUS plusfast feed; different app, package and
    method). Verified 2026-12-18 twice: HTTP 200, 406,188 B,
    identical SHA-256; the body is the same envelope. Live Version
    62.00, 17 Servers, 30 HTTPNetworks + 83 SSLNetworks,
    317/317 field envelopes open, 0 sealed.
  * Inner fields use the SAME envelope (ServerIP, ServerCloudFront,
    ServerHTTP, Username, Password, ovpnCertificate, Ovpn_Cert,
    NetworkPayload, SquidProxy, SSLSNI, SSLPayload, config_url,
    account_api, ...). The scan here is generic and recursive over
    every string, no field-name whitelist; nothing is dropped. A
    value that does not open stays encoded and is reported in
    decryptionStatus. Plain lookalikes ("true", "8080", "ovpn",
    "aaaa", ...) are shorter than any real envelope (minimum real
    envelope is 12 Base64 chars / 8 raw bytes) and are left alone.
  * Imported config file: onActivityResult reads any picked file as
    text (FileUtils.d) and applies FileUtils.e -- the same envelope
    as the catalog. The app declares no export suffix and no custom
    URI scheme, so no file suffix / text prefix is registered; see
    MNR_TUNNEL_PRO_archivos.py. A real exported sample is missing.
  * config_url / account_api decrypt to the placeholder "url" and
    cloud_get_api / cloud_post_api are empty in both the bundled
    and the live catalog: there is no cloud upload/download route
    to connect. Those four vendor endpoint keys are removed from
    the result JSON (data only); everything else is preserved.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import math
import re
import struct
import sys
import urllib.request
from pathlib import Path

MAX_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000
MASK = 0xFFFFFFFF
XXTEA_DELTA = 772515655
_KEY = b"4669"
_SHIFT = 9338  # 4669 twice, per UTF-16 code unit
CATALOG_URL = ("https://raw.githubusercontent.com/buttacuore2025/up/"
               "refs/heads/main/mnrprojson")
USER_AGENT = "Mozilla"
APP = "MNR TUNNEL PRO"
PACKAGE = "com.mnrtunnel.udp"
VERSION_NAME = "3.2"
VERSION_CODE = 36
_DROP_KEYS = ("config_url", "account_api", "cloud_get_api",
              "cloud_post_api")
_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


class DecodeError(ValueError):
    """Sanitized errors; never include configuration values."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


# ---------------------------------------------------------------- XXTEA
def _mx(total: int, y: int, z: int, p: int, e: int, k: list[int]) -> int:
    return ((((z >> 5) ^ ((y << 2) & MASK)) + ((y >> 3) ^ ((z << 4) & MASK)))
            ^ ((total ^ y) + (k[(p & 3) ^ e] ^ z))) & MASK


def _words(data: bytes) -> list[int]:
    return list(struct.unpack("<%dI" % (len(data) // 4), data))


def _key_words() -> list[int]:
    return list(struct.unpack("<4I", _KEY[:16].ljust(16, b"\0")))


def _xxtea_decrypt(data: bytes) -> bytes | None:
    if not data or len(data) % 4:
        return None
    n = len(data) // 4
    if n < 2:
        return None
    v = _words(data)
    k = _key_words()
    rounds = 6 + 52 // n  # Ve.n: the app's own round count
    total = (rounds * XXTEA_DELTA) & MASK
    y = v[0]
    while total:
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(total, y, z, p, e, k)) & MASK
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(total, y, z, 0, e, k)) & MASK
        y = v[0]
        total = (total - XXTEA_DELTA) & MASK
    length = v[-1]
    if not (n * 4 - 7 <= length <= n * 4 - 4):
        return None
    return struct.pack("<%dI" % (n - 1), *v[:-1])[:length]


def _xxtea_encrypt(data: bytes) -> bytes:
    """Inverse of _xxtea_decrypt (Ve.p), for synthetic round-trips."""
    n = (len(data) + 7) // 4
    if n < 2:
        n = 2
    padded = data.ljust((n - 1) * 4, b"\0")
    v = _words(padded) + [len(data)]
    k = _key_words()
    rounds = 6 + 52 // n
    total = 0
    z = v[n - 1]
    for _ in range(rounds):
        total = (total + XXTEA_DELTA) & MASK
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _mx(total, y, z, p, e, k)) & MASK
            z = v[p]
        y = v[0]
        v[n - 1] = (v[n - 1] + _mx(total, y, z, n - 1, e, k)) & MASK
        z = v[n - 1]
    return struct.pack("<%dI" % n, *v)


# ------------------------------------------------------------- envelope
def _shift(text: str, delta: int) -> str:
    raw = text.encode("utf-16-be", "surrogatepass")
    units = struct.unpack(">%dH" % (len(raw) // 2), raw)
    out = b"".join(struct.pack(">H", (u + delta) & 0xFFFF) for u in units)
    return out.decode("utf-16-be", "surrogatepass")


def show(text: str) -> str | None:
    """FileUtils.e: Base64 -> XXTEA decrypt -> shift -9338."""
    try:
        raw = base64.b64decode("".join(text.split()), validate=True)
    except (ValueError, binascii.Error):
        return None
    plain = _xxtea_decrypt(raw)
    if plain is None:
        return None
    try:
        return _shift(plain.decode("utf-8"), -_SHIFT)
    except UnicodeError:
        return None


def hide(text: str) -> str:
    """FileUtils.NethWs3Dev: shift +9338 -> XXTEA encrypt -> Base64."""
    shifted = _shift(text, _SHIFT)
    return base64.b64encode(
        _xxtea_encrypt(shifted.encode("utf-8"))).decode("ascii")


def _printable(text: str) -> bool:
    return bool(text) and all(c.isprintable() or c in "\n\r\t"
                              for c in text)


def _is_envelope(value) -> bool:
    # Real envelopes are >= 12 Base64 chars (8 raw bytes); shorter
    # Base64-shaped strings in this catalog are plain values
    # ("true", "8080", "ovpn", "aaaa", "1080", ...).
    return (isinstance(value, str) and len(value) >= 12
            and len(value) % 4 == 0 and bool(_B64_RE.match(value)))


def _open_field(value: str) -> str | None:
    opened = show(value)
    if opened is not None and _printable(opened):
        return opened
    return None


def decode_fields(doc: dict, strict: bool = False) -> tuple[dict, dict]:
    """Generic recursive scan: open every field envelope in the doc.

    Every key is preserved and scanned (no whitelist). A decrypted
    string that is itself a JSON object/array string is scanned
    inside and re-serialized only if something inside opened.
    Returns (document, stats) with counts/locations only, never
    credential values. A sealed field stays encoded and is
    reported in the stats (strict mode raises instead).
    """
    stats = {"locations": 0, "unique": 0, "decoded": 0, "failed": 0,
             "failed_fields": []}
    cache: dict[str, str | None] = {}

    def open_cached(value: str):
        if value not in cache:
            cache[value] = _open_field(value)
            stats["unique"] += 1
        return cache[value]

    def walk(node, where, envelope=True):
        if isinstance(node, dict):
            return {name: walk(value, f"{where}.{name}" if where
                               else str(name))
                    for name, value in node.items()}
        if isinstance(node, list):
            return [walk(value, f"{where}[{index}]")
                    for index, value in enumerate(node)]
        if isinstance(node, str) and node:
            if envelope and _is_envelope(node):
                stats["locations"] += 1
                opened = open_cached(node)
                if opened is None:
                    stats["failed_fields"].append(where)
                    return node
                stats["decoded"] += 1
                return walk(opened, where, envelope=False)
            stripped = node.strip()
            if stripped[:1] in ("{", "["):
                try:
                    inner = json.loads(stripped)
                except Exception:
                    return node
                if isinstance(inner, (dict, list)):
                    before = stats["decoded"]
                    scanned = walk(inner, where)
                    if stats["decoded"] != before:
                        return json.dumps(scanned, ensure_ascii=False)
            return node
        return node

    result = walk(doc, "")
    stats["failed_fields"] = sorted(set(stats["failed_fields"]))
    stats["failed"] = len(stats["failed_fields"])
    if stats["failed"] and strict:
        raise DecodeError(
            "FIELD_DECRYPT_FAILED",
            f"{stats['failed']} campos protegidos no abrieron "
            f"(ej. {stats['failed_fields'][0]}); no se devuelve parcial.")
    return result, stats


# ------------------------------------------------------------------ JSON
def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _validate(doc):
    pending, count = [(doc, 0)], 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise DecodeError("SIZE_LIMIT",
                              "El JSON supera el límite de complejidad.")
        if isinstance(value, dict):
            pending.extend((v, depth + 1) for v in value.values())
            pending.extend((k, depth + 1) for k in value)
        elif isinstance(value, list):
            pending.extend((v, depth + 1) for v in value)
        elif isinstance(value, float) and not math.isfinite(value):
            raise DecodeError("INVALID_JSON", "Número JSON no finito.")
        elif isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeError as exc:
                raise DecodeError("INVALID_JSON",
                                  "Unicode JSON inválido.") from exc
    return doc


def _json(data: bytes) -> dict:
    try:
        doc = json.loads(data.decode("utf-8"),
                         object_pairs_hook=_unique,
                         parse_constant=lambda c: (_ for _ in ()).throw(
                             ValueError("nonfinite")))
    except DecodeError:
        raise
    except Exception as exc:
        raise DecodeError("INVALID_JSON",
                          "JSON inválido o con claves duplicadas.") from exc
    if not isinstance(doc, dict):
        raise DecodeError("WRONG_DOCUMENT",
                          "El documento debe ser un objeto JSON.")
    return _validate(doc)


def _text(data: bytes | str) -> str:
    if isinstance(data, bytes):
        if len(data) > MAX_BYTES:
            raise DecodeError("SIZE_LIMIT", "Entrada demasiado grande.")
        try:
            return data.decode("utf-8-sig")
        except UnicodeError as exc:
            raise DecodeError("INVALID_TEXT",
                              "La entrada no es texto UTF-8.") from exc
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "Entrada demasiado grande.")
    return data


def _outer_document(text: str) -> dict:
    compact = "".join(text.split())
    if compact.startswith("{"):
        return _json(compact.encode("utf-8"))
    opened = show(compact)
    if opened is None:
        raise DecodeError("DECRYPT_FAILED",
                          "El sobre MNR TUNNEL PRO no abrió.")
    return _json(opened.encode("utf-8"))


def decode(data: bytes | str) -> dict:
    """Open a catalog/imported-config body, inner fields included.

    Vendor endpoint keys are dropped (data only); a field that
    stays sealed is reported in decryptionStatus, never hidden.
    """
    doc = _outer_document(_text(data))
    result, stats = decode_fields(doc, strict=False)
    for key in _DROP_KEYS:
        result.pop(key, None)
    if stats["failed"]:
        result["decryptionStatus"] = {
            "complete": False,
            "unresolvedFields": stats["failed"],
            "locations": stats["failed_fields"],
        }
    return result


def run(file_bytes: bytes | str) -> str | None:
    try:
        return json.dumps(decode(file_bytes), ensure_ascii=False,
                          indent=2, allow_nan=False) + "\n"
    except DecodeError:
        return None


def fetch_catalog(url: str = CATALOG_URL) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        if response.status != 200:
            raise DecodeError("REMOTE_RESPONSE_INVALID",
                              f"HTTP {response.status} al descargar "
                              "el catálogo.")
        body = response.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT",
                          "El catálogo supera el límite de tamaño.")
    return body


def _self_test() -> str:
    seed = Path(__file__).with_name("mtk.hs").read_bytes()
    doc = decode(seed)
    assert doc["Version"] == "50.57", doc.get("Version")
    assert len(doc["Servers"]) == 5
    assert len(doc["HTTPNetworks"]) == 4
    assert len(doc["SSLNetworks"]) == 4
    assert "decryptionStatus" not in doc
    for key in _DROP_KEYS:
        assert key not in doc
    outer = _outer_document(seed.decode("utf-8"))
    _doc, stats = decode_fields(outer, strict=False)
    assert stats["locations"] == 48 and stats["decoded"] == 48
    assert stats["failed"] == 0
    # Synthetic round-trip with the app's own hide/show pair.
    assert show(hide("1")) == "1"
    assert show(hide("url")) == "url"
    return ("self-test OK: seed mtk.hs Version 50.57, 5 servidores / "
            "4+4 redes, 48/48 campos abiertos, 0 sellados, "
            "sin APIs de descarga")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decodificador de catálogo MNR TUNNEL PRO 3.2 "
                    "(com.mnrtunnel.udp).")
    parser.add_argument("--url", nargs="?", const=CATALOG_URL,
                        default=None,
                        help="Descarga el catálogo vivo (URL por defecto).")
    parser.add_argument("--file", default=None,
                        help="Lee un cuerpo local (sobre Base64 o JSON).")
    parser.add_argument("--self-test", action="store_true",
                        help="Verifica el seed mtk.hs incluido.")
    parser.add_argument("-o", "--output", default=None)
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            print(_self_test())
            return 0
        if args.url:
            raw = fetch_catalog(args.url)
        elif args.file:
            raw = Path(args.file).read_bytes()
        else:
            parser.error("usa --url, --file o --self-test")
            return 2
        out = json.dumps(decode(raw), ensure_ascii=False, indent=2,
                         allow_nan=False) + "\n"
    except DecodeError as exc:
        print(f"error [{exc.code}]: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"guardado en {args.output}")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
