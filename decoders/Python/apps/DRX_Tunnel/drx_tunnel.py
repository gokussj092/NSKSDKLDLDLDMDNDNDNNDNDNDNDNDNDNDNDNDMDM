#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DRX TUNNEL (com.drxtunnel.app) - Decodificador de archivos .drx y texto DRX.

Decodifica los perfiles exportados por DRX TUNNEL (version 1.1, code 2).
La app no tiene catalogo en vivo: los perfiles los importa el usuario
(Option 1 / Standard mode: Servers + Networks) y no hay endpoint remoto
de servidores en el APK (verificado en el descompilado jadx; las unicas
URLs son servicios publicos de IP/speedtest/DNS).

Formatos (extraidos del APK 1.1, com/drxtunnel/app/utils/
Option1ProfileTransfer.java, AppBoundTransferCrypto.java y
PairedTransferCrypto.java; el importador esta en
activities/OpenVPNClient.java lambda$importOption1Profile$0):

  DRX4:<base64>   Con passphrase (actual). Base64 estandar de:
                    header[33] = 0x04 || iterations int32 BE ||
                                 salt[16] || iv[12]
                    || ciphertext+tag AES-256-GCM (tag 16 B)
                  clave = PBKDF2-HMAC-SHA256(passphrase, salt,
                          iterations, 32); iterations de fabrica
                          600000, aceptadas 100000..5000000.
                  AAD = header[33]. Plaintext = gzip(JSON UTF-8).
  DRX2:<base64>   Con passphrase (anterior). salt[16] || iv[12] ||
                  ciphertext+tag AES-256-GCM, sin AAD;
                  clave = PBKDF2-HMAC-SHA1(passphrase, salt, 200000, 32).
                  Plaintext = gzip(JSON UTF-8).
  SKYVPN1:<b64>   Legado, identico a DRX2 (la app lo acepta al importar).
  DRX1:<base64>   Sellado a la instalacion: AES-256-GCM con clave
                  generada en el AndroidKeyStore de ESA instalacion
                  (alias drx_transfer_aes_v1, no exportable).
                  Layout: 0x01 || iv[12] || ct+tag, AAD =
                  "com.drxtunnel.transfer.file.v1". Sin esa clave no
                  se puede abrir: se reporta sellado, nunca se inventa.
  DRX3:<base64>   Para un solo telefono: clave AES aleatoria envuelta
                  con RSA-2048 OAEP a la clave publica del telefono
                  receptor (drx://pair/v1/...); la privada vive en su
                  AndroidKeyStore. Sellado honesto igual que DRX1.
  JSON plano      El importador tambien acepta el JSON sin cifrar
                  ({"Format":"drx-option1-profile",...} o backup
                  {"Format":"drx-option1-backup","Profiles":[...]}).

El JSON descifrado se devuelve COMPLETO, todos los campos tal cual
(ProfileName, Servers[], Networks[] y cualquier campo extra), sin
quitar ninguno. La passphrase la elige quien exporta (la app exige
>= 8 caracteres al exportar); sin ella un DRX2/DRX4/SKYVPN1 no abre.

Capa interna por campo (FileUtils.hideJson/showJson del APK): varios
campos de Servers[]/Networks[] viajan ademas "ocultos" dentro del
JSON, como blobs Base64. Al guardar, la app hace
hideJson(x) = Base64(XXTEA(UTF-8(x con cada unidad UTF-16 +4669
dos veces), clave "4669")) con DELTA XXTEA no estandar 772515655
(0x2E0BA747) y clave rellenada con ceros a 16 bytes; al usarlos,
showJson() invierte eso (XXTEA + resta 4669 dos veces por unidad
UTF-16). Es una clave embebida fija, no depende de la passphrase
del sobre: ServerCloudFront (p. ej. el enlace vless:// completo),
ServerIP, ServerHTTP, ProxyHost, Username, Password y
ovpnCertificate en Servers[]; SNI, NetworkPayload, SquidProxy,
NetworkFrontQuery, NetworkBackQuery, SSLSNI y SSLPayload en
Networks[] se devuelven aqui ya en claro (show_json/unhide_profile).
Un valor que no es un blob hideJson valido (p. ej. ya en claro en un
JSON plano) se deja tal cual, igual que tolera la app.

Uso:
    python3 drx_tunnel.py <archivo.drx> [--password CLAVE] [-o salida.json]
    python3 drx_tunnel.py --text "DRX4:..." [--password CLAVE]

Sin -o, imprime el JSON en stdout. El resumen va a stderr.
Requiere: cryptography (AES-256-GCM). Python >= 3.10.

Creditos: SP-DECODE, @GhostDeve, https://t.me/+N4CnTYwQQ-w0MjNh,
@Gh0stDeveloper.
"""

import argparse
import base64
import gzip
import hashlib
import json
import struct
import sys

MAX_CHARS = 16_777_216
MAX_PLAINTEXT = 10_485_760
PASSPHRASE_PREFIXES = ("DRX4:", "DRX2:", "SKYVPN1:")
SEALED_PREFIXES = ("DRX1:", "DRX3:")


class DecodeError(Exception):
    """Archivo/texto DRX invalido o no soportado."""


class PasswordRequired(DecodeError):
    """DRX2/DRX4/SKYVPN1 sin passphrase del exportador."""


class AuthFailed(DecodeError):
    """Passphrase incorrecta o datos danados (tag GCM no verifica)."""


def _b64decode(text: str) -> bytes:
    try:
        return base64.b64decode("".join(text.split()), validate=False)
    except (ValueError, base64.binascii.Error) as exc:
        raise DecodeError("Base64 invalido en el sobre DRX.") from exc


# --- Capa interna hideJson/showJson (FileUtils + XxTea + En2/De2) ---
# getPass() fijo "4669": clave XXTEA y desplazamiento por unidad UTF-16.
_HIDE_PASS = "4669"
_HIDE_SHIFT = 2 * 4669  # En2/De2 se aplican dos veces
_XXTEA_DELTA = 772515655  # 0x2E0BA747, NO el 0x9E3779B9 estandar
_MASK32 = 0xFFFFFFFF

HIDDEN_SERVER_FIELDS = ("ServerIP", "ServerCloudFront", "ServerHTTP",
                        "ProxyHost", "Username", "Password",
                        "ovpnCertificate")
HIDDEN_NETWORK_FIELDS = ("SNI", "NetworkPayload", "SquidProxy",
                         "NetworkFrontQuery", "NetworkBackQuery",
                         "SSLSNI", "SSLPayload")


def _xxtea_mx(sum_: int, y: int, z: int, p: int, e: int,
              k: list) -> int:
    return ((((sum_ ^ y) + (k[(p & 3) ^ e] ^ z)) & _MASK32)
            ^ ((((z >> 5) ^ ((y << 2) & _MASK32))
                + ((y >> 3) ^ ((z << 4) & _MASK32))) & _MASK32)) & _MASK32


def _xxtea_to_ints(data: bytes, include_len: bool) -> list:
    count = (len(data) + 3) // 4
    values = [0] * (count + 1 if include_len else count)
    if include_len:
        values[count] = len(data)
    for i, byte in enumerate(data):
        values[i >> 2] |= byte << ((i & 3) << 3)
    return values


def _xxtea_to_bytes(values: list, include_len: bool) -> bytes | None:
    length = len(values) << 2
    if include_len:
        plain_len = values[-1]
        if plain_len < length - 7 or plain_len > length - 4:
            return None  # XxTea.toByteArray: longitud invalida -> null
        length = plain_len
    return bytes((values[i >> 2] >> ((i & 3) << 3)) & 0xFF
                 for i in range(length))


def _xxtea_key_ints(key: bytes) -> list:
    return _xxtea_to_ints(key.ljust(16, b"\x00")[:16], False)


def _xxtea_encrypt(data: bytes, key: bytes) -> bytes:
    if not data:
        return data
    v = _xxtea_to_ints(data, True)
    k = _xxtea_key_ints(key)
    n = len(v) - 1
    if n >= 1:
        rounds = 52 // len(v) + 6
        z, sum_ = v[n], 0
        for _ in range(rounds):
            sum_ = (sum_ + _XXTEA_DELTA) & _MASK32
            e = (sum_ >> 2) & 3
            for p in range(n):
                v[p] = (v[p] + _xxtea_mx(sum_, v[p + 1], z, p, e, k)) \
                    & _MASK32
                z = v[p]
            v[n] = (v[n] + _xxtea_mx(sum_, v[0], z, n, e, k)) & _MASK32
            z = v[n]
    return _xxtea_to_bytes(v, False)


def _xxtea_decrypt(data: bytes, key: bytes) -> bytes | None:
    if not data:
        return data
    v = _xxtea_to_ints(data, False)
    k = _xxtea_key_ints(key)
    n = len(v) - 1
    if n >= 1:
        y = v[0]
        sum_ = ((52 // len(v)) + 6) * _XXTEA_DELTA & _MASK32
        while sum_ != 0:
            e = (sum_ >> 2) & 3
            for p in range(n, 0, -1):
                v[p] = (v[p] - _xxtea_mx(sum_, y, v[p - 1], p, e, k)) \
                    & _MASK32
                y = v[p]
            v[0] = (v[0] - _xxtea_mx(sum_, y, v[n], 0, e, k)) & _MASK32
            y = v[0]
            sum_ = (sum_ - _XXTEA_DELTA) & _MASK32
    return _xxtea_to_bytes(v, True)


def hide_json(text: str) -> str:
    """Espejo de FileUtils.hideJson: "" si el texto es vacio."""
    if not text:
        return ""
    units = struct.unpack(
        ">%dH" % (len(text.encode("utf-16-be", "surrogatepass")) // 2),
        text.encode("utf-16-be", "surrogatepass"))
    shifted = "".join(chr((u + _HIDE_SHIFT) & 0xFFFF) for u in units)
    return base64.b64encode(
        _xxtea_encrypt(shifted.encode("utf-8"),
                       _HIDE_PASS.encode("utf-8"))).decode("ascii")


def show_json(blob: str) -> str | None:
    """Espejo de FileUtils.showJson, con validacion estricta.

    Devuelve el texto en claro, "" para un blob vacio, o None si el
    valor no es un blob hideJson valido (la app devuelve "" en ese
    caso y sigue con el valor tal cual; aqui None permite distinguir
    "ya estaba en claro" de un descifrado real y no tocarlo).
    """
    if not isinstance(blob, str) or not blob.strip():
        return "" if isinstance(blob, str) else None
    compact = "".join(blob.split())
    try:
        raw = base64.b64decode(compact, validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    if len(raw) < 8 or len(raw) % 4:
        return None
    plain = _xxtea_decrypt(raw, _HIDE_PASS.encode("utf-8"))
    if plain is None:
        return None
    try:
        shifted = plain.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not shifted or any(ord(c) > 0xFFFF for c in shifted):
        return None
    units = [(ord(c) - _HIDE_SHIFT) & 0xFFFF for c in shifted]
    text = struct.pack(">%dH" % len(units), *units).decode(
        "utf-16-be", "surrogatepass")
    if any(ord(c) < 0x20 and c not in "\t\r\n" for c in text):
        return None
    # Verificacion exacta: re-ocultar debe reproducir el mismo blob.
    if base64.b64decode(hide_json(text)) != raw:
        return None
    return text


def unhide_profile(profile):
    """Descifra in situ los campos hideJson de Servers/Networks.

    Recorre tambien Profiles[] (backup). Los valores que no son
    blobs validos quedan tal cual. Devuelve el mismo objeto.
    """
    if isinstance(profile, dict):
        for key, fields in (("Servers", HIDDEN_SERVER_FIELDS),
                            ("Networks", HIDDEN_NETWORK_FIELDS)):
            items = profile.get(key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        for field in fields:
                            value = item.get(field)
                            if isinstance(value, str) and value:
                                shown = show_json(value)
                                if shown:
                                    item[field] = shown
        profiles = profile.get("Profiles")
        if isinstance(profiles, list):
            for sub in profiles:
                unhide_profile(sub)
    return profile


def _aes_gcm_decrypt(key: bytes, iv: bytes, ct_and_tag: bytes,
                     aad: bytes | None) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:  # pragma: no cover
        raise DecodeError("Falta el paquete 'cryptography' (AES-256-GCM).") from exc
    from cryptography.exceptions import InvalidTag
    try:
        return AESGCM(key).decrypt(iv, ct_and_tag, aad)
    except InvalidTag as exc:
        raise AuthFailed(
            "Passphrase incorrecta o transferencia DRX danada.") from exc


def _gunzip(data: bytes) -> bytes:
    try:
        out = gzip.decompress(data)
    except (OSError, EOFError) as exc:
        raise DecodeError("El plaintext DRX no es gzip valido.") from exc
    if len(out) > MAX_PLAINTEXT:
        raise DecodeError("El plaintext DRX supera el tamano permitido.")
    return out


def _plaintext_result(raw: bytes, envelope: str) -> dict:
    text = raw.decode("utf-8", errors="strict")
    try:
        parsed = json.loads(text)
    except ValueError:
        return {"envelope": envelope, "decryptionStatus": "complete",
                "plaintext": text}
    if isinstance(parsed, dict):
        # JSON completo, sin quitar ningun campo; la capa interna
        # hideJson de Servers/Networks se devuelve ya en claro.
        return unhide_profile(parsed)
    return {"envelope": envelope, "decryptionStatus": "complete",
            "profile": parsed}


def sealed_result(prefix: str, payload_b64: str) -> dict:
    """DRX1/DRX3: sellado honesto, con metadatos del sobre y 0 campos."""
    raw = _b64decode(payload_b64)
    if prefix == "DRX1:":
        reason = ("AES-256-GCM con clave no exportable del AndroidKeyStore "
                  "de la instalacion que exporto (alias "
                  "drx_transfer_aes_v1); solo esa instalacion lo abre.")
        status = "sealed_app_bound"
    else:
        reason = ("Clave AES envuelta con RSA-2048 OAEP a la clave publica "
                  "del telefono receptor; la privada vive en su "
                  "AndroidKeyStore y no sale de ahi.")
        status = "sealed_paired_device"
    return {
        "envelope": prefix.rstrip(":"),
        "decryptionStatus": status,
        "sealed": True,
        "sealedReason": reason,
        "envelopeBytes": len(raw),
        "fieldsDecrypted": 0,
    }


def decrypt_drx(text: str, password: str | None = None) -> dict:
    """Decodifica un .drx / texto DRX completo. Devuelve el JSON entero."""
    if not isinstance(text, str):
        raise DecodeError("Entrada DRX invalida.")
    value = text.strip()
    if not value or len(value) > MAX_CHARS:
        raise DecodeError("Entrada DRX vacia o demasiado grande.")
    for prefix in SEALED_PREFIXES:
        if value.startswith(prefix):
            return sealed_result(prefix, value[len(prefix):])
    if value.startswith("DRX4:"):
        if not password:
            raise PasswordRequired(
                "Este DRX4 pide la passphrase de quien lo exporto.")
        raw = _b64decode(value[5:])
        if len(raw) <= 33 + 16 or raw[0] != 4:
            raise DecodeError("Sobre DRX4 incompleto o de una version nueva.")
        iterations = struct.unpack(">I", raw[1:5])[0]
        if not 100_000 <= iterations <= 5_000_000:
            raise DecodeError("Sobre DRX4 danado (iteraciones fuera de rango).")
        salt, iv = raw[5:21], raw[21:33]
        key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                   salt, iterations, 32)
        plain = _aes_gcm_decrypt(key, iv, raw[33:], raw[:33])
        return _plaintext_result(_gunzip(plain), "DRX4")
    for prefix in ("DRX2:", "SKYVPN1:"):
        if value.startswith(prefix):
            if not password:
                raise PasswordRequired(
                    "Este %s pide la passphrase de quien lo exporto."
                    % prefix.rstrip(":"))
            raw = _b64decode(value[len(prefix):])
            if len(raw) <= 28 + 16:
                raise DecodeError("Sobre %s incompleto." % prefix)
            salt, iv = raw[:16], raw[16:28]
            key = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"),
                                       salt, 200_000, 32)
            plain = _aes_gcm_decrypt(key, iv, raw[28:], None)
            return _plaintext_result(_gunzip(plain), prefix.rstrip(":"))
    # JSON plano (el importador de la app tambien lo acepta).
    try:
        parsed = json.loads(value)
    except ValueError as exc:
        raise DecodeError(
            "No es un archivo DRX reconocido (DRX1/2/3/4, SKYVPN1 o JSON)."
        ) from exc
    if isinstance(parsed, dict) and ("Servers" in parsed
                                     or "Profiles" in parsed
                                     or str(parsed.get("Format", ""))
                                     .startswith(("drx-", "skyvpn-"))):
        return unhide_profile(parsed)
    raise DecodeError("JSON sin forma de perfil DRX (Servers/Networks).")


def decode_text(text: str, password: str | None = None) -> str:
    """Contrato de texto: solo esquemas inequívocos DRX*/SKYVPN1."""
    value = (text or "").strip()
    if not value.startswith(PASSPHRASE_PREFIXES + SEALED_PREFIXES):
        raise DecodeError("Texto DRX no reconocido.")
    result = decrypt_drx(value, password)
    return json.dumps(result, ensure_ascii=False, indent=2)


def count_fields(obj) -> int:
    if isinstance(obj, dict):
        return sum(1 + count_fields(v) for v in obj.values())
    if isinstance(obj, list):
        return sum(count_fields(v) for v in obj)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decodificador DRX TUNNEL .drx / texto DRX "
                    "(SP-DECODE, @GhostDeve, @Gh0stDeveloper)")
    parser.add_argument("file", nargs="?", help="archivo .drx")
    parser.add_argument("--text", help="texto DRX4:/DRX2:/SKYVPN1:/DRX1:/DRX3:")
    parser.add_argument("--password", help="passphrase del exportador")
    parser.add_argument("-o", "--output", help="escribir JSON a este archivo")
    args = parser.parse_args(argv)
    if bool(args.file) == bool(args.text):
        parser.error("pasa un archivo .drx o --text, no ambos")
    try:
        if args.text:
            result = decrypt_drx(args.text, args.password)
        else:
            with open(args.file, "r", encoding="utf-8", errors="strict") as fh:
                result = decrypt_drx(fh.read(), args.password)
    except PasswordRequired as exc:
        print("PASSWORD_REQUIRED: %s" % exc, file=sys.stderr)
        return 3
    except AuthFailed as exc:
        print("AUTH_FAILED: %s" % exc, file=sys.stderr)
        return 3
    except (DecodeError, OSError, UnicodeError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 1
    out = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out + "\n")
    else:
        print(out)
    sealed = result.get("sealed") if isinstance(result, dict) else False
    print("DRX TUNNEL: %s, %d campos%s" % (
        result.get("envelope", result.get("Format", "perfil"))
        if isinstance(result, dict) else "perfil",
        count_fields(result),
        ", SELLADO (0 descifrados)" if sealed else ", 0 sellados"),
        file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
