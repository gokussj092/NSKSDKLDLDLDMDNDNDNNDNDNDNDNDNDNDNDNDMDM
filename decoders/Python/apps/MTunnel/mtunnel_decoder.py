#!/usr/bin/env python3
"""MTunnel (.MX / MTX2) decoder — lote 37 — ESTADO: PARCIAL (sin abrir).

Referencia: script del suscriptor MTunnel_1_jymm.py (HCTools HCDecryptor, GPL v3,
revisado completo antes de ejecutarse; copia en subscriber_hcdecryptor.py):
  clave = SHA1(password)[:16], AES-ECB, el claro contiene '[splitConfig]'.
El .MX real NO abre con ese script tal cual: el archivo es binario (no es texto
UTF-8 ofuscado) y mide 1194 B, que no es multiplo de 16 tras la magia MTX2 de
4 B, asi que el AES-ECB del script falla en longitud con todas sus claves.

Este modulo documenta el formato y el barrido sistematico realizado en
probe_mtx2.py (AES ECB/CBC/CTR/CFB/OFB/GCM, ChaCha20-Poly1305, XXTEA variante
HX + estandar, DES/3DES, RC4, PBKDF2, XOR repetido/de un byte y XOR con los
bytes bajos de la lista CJK del HCDecryptor; 60+ claves x 6 derivaciones,
offsets 0-64): 0 aperturas reales. Los 34 "hits" de un segundo barrido fueron
falsos positivos (primer byte '{' por azar 1/256 con basura despues, sin
estructura); el chequeo estricto de imprimibilidad de probe_mtx2.py da 0.

Para desbloquearlo hace falta: el APK de MTunnel (para hallar la clave y el
algoritmo reales, el endpoint de catalogo en vivo, el icono y el paquete), o
la clave/algoritmo correctos del autor/suscriptor. Sin eso, no se inventa
ninguna clave ni se fuerza ninguna apertura.
"""
from __future__ import annotations

import hashlib
import struct

MAGIC = b"MTX2"
VALUE_MAP = [
    'payload', 'payloadProxyURL', 'shouldNotWorkWithRoot', 'lockPayloadAndServers',
    'expiryDate', 'hasNotes', 'noteField2', 'sshAddress', 'onlyAllowOnMobileData',
    'unlockRemoteProxy', 'unknown', 'vpnAddress', 'sslSni', 'shouldConnectUsingSSH',
    'udpgwPort', 'lockPayload', 'hasHWID', 'hwid', 'noteField1',
    'unlockUserAndPassword', 'sslAndPayloadMode', 'enablePassword', 'password',
]


def parse_mx(data: bytes) -> dict:
    """Valida la envolvente MTX2; el descifrado queda pendiente de la clave real."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 4:
        raise ValueError("archivo .MX vacio o truncado")
    if bytes(data[:4]) != MAGIC:
        raise ValueError("magia distinta de MTX2")
    return {
        "magic": "MTX2",
        "total_bytes": len(data),
        "ciphertext_bytes_after_magic": len(data) - 4,
        "ciphertext_mod_16": (len(data) - 4) % 16,
        "ciphertext_mod_4": (len(data) - 4) % 4,
        "decrypted": False,
        "status": "PARTIAL - sealed; key/algorithm unknown (see REPORTE.md)",
    }


def hc_decrypt(contents: bytes, key: str) -> bytes:
    """Algoritmo de referencia del script del suscriptor (HCDecryptor)."""
    from Crypto.Cipher import AES
    from Crypto.Hash import SHA1
    decryption_key = SHA1.new(data=bytes(key, 'utf-8')).digest()[:16]
    return AES.new(decryption_key, AES.MODE_ECB).decrypt(contents)


def main() -> int:
    import json
    import sys
    from pathlib import Path
    if len(sys.argv) != 2:
        print("usage: mtunnel_decoder.py <archivo.MX>", file=sys.stderr)
        return 2
    data = Path(sys.argv[1]).read_bytes()
    print(json.dumps(parse_mx(data), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
