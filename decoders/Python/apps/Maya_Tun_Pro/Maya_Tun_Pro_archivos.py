#!/usr/bin/env python3
"""MAYA TUN PRO 43.0 ``.maya`` file decoder (standard library only).

Wired in ``engine.py`` as the C8 override for the ``maya`` suffix,
with the frozen C0 route (``decoders/Python/maya.py`` ->
``_noobcrypt.decrypt_profile``) kept as fallback. Same scheme as the
C0 route: Base64 -> AES-256-CBC (IV prefix) -> JSON, inner fields
opened with the generic recursive NoobCrypt scan (modes 0/1/4);
sealed fields stay encoded and are reported in
``decryptionStatus``. Result is decrypted data only (download APIs
and ad IDs stripped). No real ``.maya`` export has been supplied:
VERIFIED_SYNTHETIC round-trip.

Usage: ``Maya_Tun_Pro_archivos.py [--self-test] [file]``; with no
file it reads stdin (the worker bridge passes the input file path).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

if __package__ and __package__.startswith("decoders."):
    from . import codec
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import codec


def run(data: bytes) -> str:
    """Decode .maya file bytes -> result JSON text."""
    return codec.render(codec.decode_profile(data))


def self_test() -> int:
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))

    profile = {
        "Name": "SYNTHETIC MAYA", "Protocol": 1,
        "ServerIPHost": codec.encrypt_field("example.org", bytes(12)),
        "Payload": codec.encrypt_field_cbc("GET / HTTP/1.1", bytes(16)),
        "DefUpdateURL": "https://example.invalid/api/app?json=X",
        "Banner_ID": "ca-app-pub-0000000000000000/0000000000",
    }
    out = json.loads(run(codec.build_maya_file(profile, b"\x01" * 16)))
    check("file-name", out["Name"] == "SYNTHETIC MAYA")
    check("file-gcm-field", out["ServerIPHost"] == "example.org")
    check("file-cbc-field", out["Payload"] == "GET / HTTP/1.1")
    check("file-drop-api-ads",
          "DefUpdateURL" not in out and "Banner_ID" not in out)
    check("file-complete-no-status", "decryptionStatus" not in out)

    import base64
    sealed = base64.b64encode(bytes(range(48))).decode("ascii")
    profile2 = {"Name": "SYNTHETIC", "Sealed": sealed}
    out2 = json.loads(run(codec.build_maya_file(profile2, b"\x02" * 16)))
    check("file-sealed-reported",
          out2["Sealed"] == sealed
          and out2["decryptionStatus"]["complete"] is False
          and out2["decryptionStatus"]["locations"] == ["Sealed"])

    for bad in (b"", b"not-base64!!!", b"<html/>"):
        try:
            run(bad)
            check("file-reject-%d" % len(bad), False)
        except codec.DecodeError:
            check("file-reject-%d" % len(bad), True)

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(("OK  " if ok else "FAIL"), name)
    print("self-test: %d/%d" % (len(checks) - len(failed), len(checks)))
    return 0 if not failed else 1


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--self-test":
        return self_test()
    try:
        if argv:
            data = Path(argv[0]).read_bytes()
        else:
            data = sys.stdin.buffer.read(codec.MAX_BYTES + 1)
        sys.stdout.write(run(data))
        return 0
    except (OSError, ValueError):
        print("No se pudo descifrar el perfil MAYA TUN PRO.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
