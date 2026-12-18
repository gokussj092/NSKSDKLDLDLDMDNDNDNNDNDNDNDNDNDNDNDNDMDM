# Reproduce

1. Unzip the APKS; read `base.apk` AndroidManifest: package/
   versionCode/versionName, `.mmt` intent, v2rayng scheme.
2. `strings` the arm64 `libgojni.so` for the endpoint/hash; locate
   FILE_SECRET (0x365722) and the adjacent 32-byte field key
   (0x365742) in `.rodata`.
3. POST the exact form body with `User-Agent: Go-http-client/1.1`;
   drop the index-3 marker, Argon2id (m=1024) + AES-256-GCM open the
   outer envelope, then generic-scan field envelopes (counts only).
4. Open `assets/configfile.json` the same way (no marker, field key).
5. Run `test_mm_tunnel_v58.py` and both decoder `--self-test`s with
   argon2-cffi + PyCryptodome available.
