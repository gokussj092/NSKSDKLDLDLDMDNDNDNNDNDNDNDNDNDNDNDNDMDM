#!/usr/bin/env python3
"""Taj Tunnel Pro TAJ-Build36 (com.tajtunnel.pro, versionCode 36): .taj files.

Standalone Python 3.10+, standard library only, no network access.
Manifest: ImportTweakActivity, VIEW, schemes content/file, mimeType */*,
pathPattern .*\\.taj; export writes Downloads/TAJTUNNELPRO/<name>.taj
(OpenVPNClient.Y). The .taj suffix was NOT registered in CAT 148.
Method (rased.vpn family, same as .rjc/.mxt): first line of the file
through PUtils.pDecrypt (libputils.so in this APK's arm64 split; the
shared 12-byte format key is present in it at file offset 0xc549b):
lowercase hex -> repeated XOR with the 12-byte key -> JNI modified
UTF-8 -> JSON profile. Policies inside the JSON (tweak_password,
tweak_expiry, hwid_lock, block_rooted) are returned verbatim, not
enforced. Synthetic round-trip verified; a real exported .taj sample
is still missing. The string "taj://" exists in the deobfuscated
string table but is loaded and discarded in OpenVPNClient's
constructor (no field, no manifest scheme, no clipboard/paste import),
so no text route is registered for this build.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import re
import sys

MAX_BYTES = 32 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 1_000_000
# Shared-family format constant, present in THIS apk's libputils.so
# (file offset 0xc549b), not a user password.
PROFILE_KEY = b"4%PdXch>fkP]"


class DecodeError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _text(data: bytes | str) -> str:
    if not isinstance(data, (bytes, str)):
        raise DecodeError("FORMAT_ERROR", "Se esperaba texto o bytes UTF-8.")
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "La entrada supera el límite de tamaño.")
    try:
        value = data.decode("utf-8-sig") if isinstance(data, bytes) else data.removeprefix("\ufeff")
        if len(value.encode("utf-8")) > MAX_BYTES:
            raise DecodeError("SIZE_LIMIT", "La entrada supera el límite de tamaño.")
    except UnicodeError as exc:
        raise DecodeError("FORMAT_ERROR", "La entrada no es UTF-8 válido.") from exc
    return value.strip()


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _nonfinite(_value):
    raise ValueError("nonfinite number")


def _validate(doc):
    pending, count = [(doc, 0)], 0
    while pending:
        value, depth = pending.pop()
        count += 1
        if depth > MAX_DEPTH or count > MAX_NODES:
            raise DecodeError("SIZE_LIMIT", "El JSON supera el límite de complejidad.")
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
                raise DecodeError("INVALID_JSON", "Unicode JSON inválido.") from exc
    return doc


def _json(data):
    try:
        doc = json.loads(data, object_pairs_hook=_unique, parse_constant=_nonfinite)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DecodeError("INVALID_JSON", "JSON inválido o con claves duplicadas.") from exc
    if not isinstance(doc, dict):
        raise DecodeError("WRONG_DOCUMENT", "El documento debe contener un objeto JSON.")
    return _validate(doc)


def _modified_utf8(data: bytes) -> str:
    # JNI GetStringUTFChars encodes UTF-16 surrogate pairs separately (CESU-8).
    # DataOutputStream.writeUTF uses the same modified UTF-8 representation.
    try:
        if any(byte >= 0xF0 for byte in data):
            raise UnicodeError("four-byte UTF-8 is not JNI modified UTF-8")
        text = data.replace(b"\xc0\x80", b"\0").decode("utf-8", errors="surrogatepass")
        return text.encode("utf-16-le", errors="surrogatepass").decode("utf-16-le")
    except UnicodeError as exc:
        raise DecodeError("DECRYPT_FAILED", "El perfil no contiene texto JNI válido.") from exc


def _to_modified_utf8(text: str) -> bytes:
    # Inverse of _modified_utf8: UTF-16 code units, each as CESU-8.
    raw = text.encode("utf-16-le", errors="surrogatepass")
    out = bytearray()
    for i in range(0, len(raw), 2):
        unit = raw[i] | (raw[i + 1] << 8)
        if unit == 0:
            out += b"\xc0\x80"
        elif unit < 0x80:
            out.append(unit)
        elif unit < 0x800:
            out.append(0xC0 | (unit >> 6))
            out.append(0x80 | (unit & 0x3F))
        else:
            out.append(0xE0 | (unit >> 12))
            out.append(0x80 | ((unit >> 6) & 0x3F))
            out.append(0x80 | (unit & 0x3F))
    return bytes(out)


def _hex_to_bytes(compact: str) -> bytes:
    # Mirrors native hexToString: pairs via std::stoi(chunk, 16); a
    # trailing lone nibble (odd-length input) parses as one digit.
    out = bytearray()
    end = len(compact) - 1 if len(compact) % 2 else len(compact)
    for i in range(0, end, 2):
        out.append(int(compact[i:i + 2], 16))
    if len(compact) % 2:
        out.append(int(compact[-1], 16))
    return bytes(out)


def decrypt_profile_text(data: bytes | str) -> str:
    compact = re.sub(r"[ \t\r\n]", "", _text(data))
    if not compact or not re.fullmatch(r"[0-9a-fA-F]+", compact):
        raise DecodeError("FORMAT_ERROR", "Se esperaba hexadecimal de un archivo .mxt.")
    encrypted = _hex_to_bytes(compact)
    plain = bytes(value ^ PROFILE_KEY[i % len(PROFILE_KEY)] for i, value in enumerate(encrypted))
    return _modified_utf8(plain)


def encrypt_profile_text(text: str) -> str:
    """Inverse of decrypt_profile_text (mirrors PUtils.pEncrypt); for round-trip tests."""
    plain = _to_modified_utf8(text)
    return bytes(value ^ PROFILE_KEY[i % len(PROFILE_KEY)] for i, value in enumerate(plain)).hex()


def decode(data: bytes | str) -> dict:
    """Return every stored field without changing names, passwords or policies."""
    return _json(decrypt_profile_text(data))


def run(file_bytes: bytes | str) -> str | None:
    try:
        return json.dumps(decode(file_bytes), ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    except DecodeError:
        return None


def _read(path: Path) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise DecodeError("SIZE_LIMIT", "El archivo supera el límite de tamaño.")
    return data


def _write_output(path: Path, rendered: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, rendered.encode("utf-8"))
    finally:
        os.close(fd)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("file", nargs="?", type=Path, help="Archivo .mxt o texto cifrado guardado")
    source.add_argument("--text", help="Contenido hexadecimal de un perfil .mxt")
    parser.add_argument("-o", "--output", type=Path, help="Guardar JSON completo; no sobrescribe")
    parser.add_argument("--summary", action="store_true",
                        help="Solo claves y recuento de campos, sin valores descifrados")
    args = parser.parse_args(argv)
    try:
        doc = decode(args.text if args.text is not None else _read(args.file))
        if args.summary:
            rendered = json.dumps({"fields": sorted(doc.keys()), "field_count": len(doc)},
                                  ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        else:
            rendered = json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        if args.output:
            _write_output(args.output, rendered)
        else:
            sys.stdout.write(rendered)
        return 0
    except DecodeError as exc:
        print(json.dumps({"error": exc.code, "message": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1
    except OSError:
        print(json.dumps({"error": "IO_ERROR", "message": "No se pudo leer o escribir el archivo."}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
