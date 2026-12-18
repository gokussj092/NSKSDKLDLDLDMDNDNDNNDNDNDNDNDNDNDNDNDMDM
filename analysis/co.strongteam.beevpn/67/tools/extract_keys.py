#!/usr/bin/env python3
"""Locate rotated K1/K2 in libgojni.so .rodata by verifying GCM tags
against the real asset (K2) and live body (K1). Writes found keys to
files; never prints key values. Usage:
  extract_keys.py <libgojni.so> <configfile.json> <live.b64> <outdir>
Requires argon2-cffi + PyCryptodome."""
import base64, pathlib, re, sys
from multiprocessing import Pool
from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import AES

def attempt(args):
    pw, blob = args
    salt, nonce, rest = blob[:16], blob[16:28], blob[28:]
    for mem in (1024, 8192):
        key = hash_secret_raw(pw, salt, time_cost=3, memory_cost=mem,
                              parallelism=1, hash_len=32, type=Type.ID, version=19)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce); cipher.update(salt)
        try:
            cipher.decrypt_and_verify(rest[:-16], rest[-16:])
            return pw, mem
        except Exception:
            pass
    return None

def main():
    lib, asset_path, live_path, outdir = sys.argv[1:5]
    data = pathlib.Path(lib).read_bytes()
    # .rodata bounds from readelf -S for this build; scan whole file is
    # also fine, candidates are deduplicated 32-char Base64 windows.
    cands = set()
    for m in re.finditer(rb"[A-Za-z0-9+/]{32,}", data):
        run = m.group(0)
        for i in range(len(run) - 31):
            cands.add(run[i:i + 32])
    asset = base64.b64decode(pathlib.Path(asset_path).read_text().strip())
    live_s = pathlib.Path(live_path).read_text().strip()
    live = base64.b64decode(live_s[:3] + live_s[4:])
    out = pathlib.Path(outdir); out.mkdir(parents=True, exist_ok=True)
    for label, blob in (("assetK2", asset), ("liveK1", live)):
        with Pool(4) as pool:
            for result in pool.imap_unordered(attempt, [(c, blob) for c in sorted(cands)], chunksize=64):
                if result:
                    pw, mem = result
                    (out / f"{label}.key").write_bytes(pw)
                    (out / f"{label}.mem").write_text(str(mem))
                    print(label, "found, memory", mem)
    print("done")

if __name__ == "__main__":
    main()
