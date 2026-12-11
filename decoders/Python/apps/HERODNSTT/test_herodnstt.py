#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pruebas sinteticas + verificacion estructural del archivo real .hdt
de HERODNSTT. No usa contrasenas reales ni fuerza nada: el archivo real
solo se inspecciona (sobre, longitudes) y se comprueba que una
contrasena incorrecta es rechazada por el tag GCM."""

import base64
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DECODER = os.path.join(HERE, "herodnstt.py")
REAL = "/home/hatch/workspace/batch39-nuevas-apps/drive/voxi-uk.hdt"
PASSWORD = "TestPass123"  # solo sintetica, nunca usada en el archivo real

SAMPLE = {
    "title": "VOXI UK (sintetico)",
    "server": "203.0.113.10",
    "username": "testuser",
    "password": "testpass",
    "nameserver": "1.1.1.1",
    "publickey": "test-public-key",
    "sshHostFingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "udpgw": "127.0.0.1:7300",
    "segments": "seg1",
    "xrayAddr": "203.0.113.10",
    "xrayPort": "443",
    "xrayUuid": "11111111-2222-3333-4444-555555555555",
    "xrayProto": "vless",
    "flag": "uk",
    "isCustom": False,
    "protocol": "magicws",
    "payload": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    "sni": "example.com",
    "dns": "8.8.8.8",
    "port": 443,
}


def run(args, **kw):
    proc = subprocess.run(
        [sys.executable, DECODER] + args,
        capture_output=True, text=True, **kw
    )
    return proc


def main():
    failures = []

    def check(name, ok, detail=""):
        print(("PASS " if ok else "FAIL ") + name + (" - " + detail if detail else ""))
        if not ok:
            failures.append(name)

    # 1. Round-trip sobre: cifrar sintetico y descifrarlo.
    sample_path = os.path.join(HERE, "test_sample.json")
    with open(sample_path, "w", encoding="utf-8") as fh:
        json.dump(SAMPLE, fh, ensure_ascii=False)
    enc_path = os.path.join(HERE, "test_sample.hdt")
    proc = run([sample_path, "-p", PASSWORD, "--encrypt", "-o", enc_path])
    check("sobre: cifrado sintetico", proc.returncode == 0, proc.stderr.strip())
    proc = run([enc_path, "-p", PASSWORD])
    try:
        got = json.loads(proc.stdout)
        check("sobre: round-trip identico", got == SAMPLE,
              "claves=%d" % len(got) if proc.returncode == 0 else proc.stderr.strip())
    except Exception as exc:
        check("sobre: round-trip identico", False, str(exc) + proc.stderr)

    # 2. Contrasena incorrecta -> GCM rechaza (tag invalido).
    proc = run([enc_path, "-p", "WrongPass999"])
    check("sobre: contrasena incorrecta rechazada",
          proc.returncode != 0 and "Error" in proc.stderr, proc.stderr.strip()[:120])

    # 3. Sin contrasena -> error claro, no intento de fuerza.
    proc = run([enc_path])
    check("sobre: sin contrasena pide contrasena",
          proc.returncode != 0 and "password" in proc.stderr.lower(),
          proc.stderr.strip()[:120])

    # 4. Legado HERO1: cifrar con la clave fija y descifrar.
    sys.path.insert(0, HERE)
    import herodnstt as h
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    plain = json.dumps(SAMPLE).encode("utf-8")
    pad = 16 - len(plain) % 16
    padded = plain + bytes([pad]) * pad
    enc = Cipher(algorithms.AES(h.LEGACY_KEY), modes.ECB())
    c = enc.encryptor()
    blob = c.update(padded) + c.finalize()
    legacy = "HERO1:" + base64.b64encode(blob).decode()
    check("HERO1: round-trip", h.decode_text(legacy) == SAMPLE)

    # 5. JSON plano + prefijos.
    check("JSON plano", h.decode_text(json.dumps(SAMPLE)) == SAMPLE)
    check("prefijo herodnstt://",
          h.decode_text("herodnstt://" + json.dumps(SAMPLE)) == SAMPLE)
    check("prefijo herodnstt-profile://",
          h.decode_text("herodnstt-profile://" + json.dumps(SAMPLE)) == SAMPLE)

    # 6. Archivo real: estructura del sobre (sin descifrar: falta la contrasena).
    raw = open(REAL, "r", encoding="utf-8").read().strip()
    check("real: empieza por herodnstt-secure://",
          raw.startswith("herodnstt-secure://"))
    env = json.loads(base64.b64decode(raw[len("herodnstt-secure://"):]))
    salt = base64.b64decode(env["salt"])
    iv = base64.b64decode(env["iv"])
    data = base64.b64decode(env["data"])
    check("real: v == 2", str(env.get("v")) == "2", "v=%r" % env.get("v"))
    check("real: salt 16 B", len(salt) == 16, "%d B" % len(salt))
    check("real: iv 12 B", len(iv) == 12, "%d B" % len(iv))
    check("real: data >= 16 B", len(data) >= 16, "%d B" % len(data))
    check("real: claves del sobre",
          sorted(env.keys()) == ["data", "iv", "salt", "v"],
          ",".join(sorted(env.keys())))

    # 7. Archivo real sin contrasena: el decoder se niega con mensaje claro.
    proc = run([REAL])
    check("real: sin contrasena se niega",
          proc.returncode != 0 and "password" in proc.stderr.lower(),
          proc.stderr.strip()[:160])

    # 8. Archivo real con una contrasena incorrecta (una sola prueba):
    #    el tag GCM debe fallar -> el sobre esta sellado, no es un
    #    problema del decoder.
    proc = run([REAL, "-p", "WrongPass999"])
    check("real: contrasena incorrecta rechazada por GCM",
          proc.returncode != 0, proc.stderr.strip()[:160])

    print()
    print("RESULTADO: %d fallos" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
