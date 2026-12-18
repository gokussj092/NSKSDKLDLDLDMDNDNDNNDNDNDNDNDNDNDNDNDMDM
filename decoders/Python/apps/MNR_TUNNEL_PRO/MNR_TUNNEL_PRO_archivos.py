#!/usr/bin/env python3
"""MNR TUNNEL PRO 3.2 (com.mnrtunnel.udp): imported config file decoder.

The app imports a config by picking any file (no declared export
suffix, no custom URI scheme in the manifest), reading it as text
(FileUtils.d) and applying FileUtils.e -- the exact same envelope
as the bundled/live catalog (see MNR_TUNNEL_PRO.py): Base64 ->
XXTEA (delta 772515655, key "4669", rounds 6 + 52 // n) -> shift
-9338 per UTF-16 code unit, with the same envelope again on the
inner fields. Plain catalog JSON is also accepted.

Because the app declares no suffix, no file format is registered
for this app in file-formats.json (the .hs suffix already belongs
to RH Tunnel Lite); this module decodes the imported content when
it is handed over explicitly. A REAL exported/imported sample from
a phone is still missing; verification is the bundled mtk.hs seed
plus a deterministic synthetic round-trip with the app's own
hide/show pair.

Usage:
  python MNR_TUNNEL_PRO_archivos.py config.txt [-o salida.json]
  python MNR_TUNNEL_PRO_archivos.py --self-test
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from MNR_TUNNEL_PRO import (  # noqa: E402
    DecodeError, decode, decode_fields, hide, run, show,
)

__all__ = ["DecodeError", "decode", "decode_fields", "hide", "run",
           "show"]


def _synthetic() -> str:
    """A config document sealed with the app's real hide() pair."""
    doc = {
        "FileName": "SYNTHETIC",
        "Version": "0.0",
        "Servers": [{
            "Name": "Synthetic",
            "ServerIP": hide("example.invalid"),
            "Username": hide("synthetic-user"),
            "Password": hide("synthetic-pass"),
            "AutoLogIn": "true",
            "SquidPort": "8080",
        }],
        "HTTPNetworks": [{
            "Name": "Synthetic HTTP",
            "NetworkPayload": hide("GET / HTTP/1.1 [lf]Host: [host]"),
            "SquidProxy": hide("[Default]"),
        }],
        "SSLNetworks": [],
    }
    return hide(json.dumps(doc, ensure_ascii=False))


def _self_test() -> str:
    doc = decode(_synthetic())
    assert doc["Servers"][0]["ServerIP"] == "example.invalid"
    assert doc["Servers"][0]["Username"] == "synthetic-user"
    assert doc["Servers"][0]["AutoLogIn"] == "true"
    assert doc["HTTPNetworks"][0]["SquidProxy"] == "[Default]"
    assert "decryptionStatus" not in doc
    seed = Path(__file__).with_name("mtk.hs").read_bytes()
    assert decode(seed)["Version"] == "50.57"
    return ("self-test OK: sintético round-trip con hide/show reales "
            "+ seed mtk.hs Version 50.57")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Decodificador de archivo importado MNR TUNNEL "
                    "PRO 3.2 (com.mnrtunnel.udp).")
    parser.add_argument("file", nargs="?", default=None,
                        help="Archivo importado (sobre Base64 o JSON).")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("-o", "--output", default=None)
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            print(_self_test())
            return 0
        if not args.file:
            parser.error("usa un archivo o --self-test")
            return 2
        raw = Path(args.file).read_bytes()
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
