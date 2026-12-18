# Reproduce

1. Unzip the APKS; read `base.apk` AndroidManifest (jadx --no-src):
   package/versionCode/versionName, `.bcnet` intent, v2rayng schemes.
2. `strings` the arm64 `libgojni.so` for the endpoint/hash; locate the
   rotated 32-byte keys in `.rodata` (offsets in ANALYSIS.md) and
   confirm pre-rotation keys are absent.
3. POST the exact form body with `User-Agent: Go-http-client/1.1`;
   drop the index-3 marker, Argon2id + AES-256-GCM open the outer
   envelope, then generic-scan field envelopes (counts only in logs).
4. Open `assets/configfile.json` the same way (no marker).
5. Run `test_jetroi_bcnet.py` with argon2-cffi + PyCryptodome for the
   field tests; envelope tests are pure stdlib.
