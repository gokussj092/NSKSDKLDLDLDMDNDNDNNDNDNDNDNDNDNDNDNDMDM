#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MegaTunnel 1.17.1: archivo .mega y texto mega-tun://.

Contenido: "mega-tun://" + Base64(nonce12 || AES-256-GCM(Y7 key) ||
tag16) -> JSON de perfil exportado (C0965cf/C2232tn). Los campos
xSaved* (salvo xSavedProxyPort) van en doble Base64 y se abren en
claro; el resto del JSON (locks, expiry, HWIDs, TunType...) se
conserva completo. isPassLocked/configPassword son datos del perfil,
no puerta criptografica: abre sin contrasena del exportador.
Solo stdlib. Sin muestra .mega real todavia: round-trip sintetico.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

if __package__:
    from .codec import (DecodeError, decode_file, decode_text,
                        double_b64, encrypt_profile, render)
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from codec import (DecodeError, decode_file, decode_text,
                       double_b64, encrypt_profile, render)

__all__ = ["DecodeError", "decode", "decode_text", "main"]


def decode(data) -> dict:
    return decode_file(data)


def _self_test() -> int:
    profile = {"file.appVersionCode": 17, "isPassLocked": True,
               "configPassword": "x", "TunType": 1,
               "xSavedPayload": double_b64("GET / HTTP/1.1\r\nHost: h\r\n"),
               "xSavedSNI": double_b64("sni.example"),
               "xSavedProxyPort": "8080"}
    text = encrypt_profile(profile, b"\x03" * 12)
    out = decode_text(text)
    assert out["xSavedPayload"].startswith("GET /")
    assert out["xSavedSNI"] == "sni.example"
    assert out["xSavedProxyPort"] == "8080"
    assert decode(text.encode()) == out
    print("MegaTunnel .mega/mega-tun:// self-test OK")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", type=Path)
    parser.add_argument("--stdin", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            return _self_test()
        if args.stdin or not args.file:
            data = sys.stdin.buffer.read()
        else:
            data = args.file.read_bytes()
        print(render(decode(data)))
        return 0
    except (OSError, ValueError) as exc:
        print(f"No se pudo abrir el perfil MegaTunnel: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
