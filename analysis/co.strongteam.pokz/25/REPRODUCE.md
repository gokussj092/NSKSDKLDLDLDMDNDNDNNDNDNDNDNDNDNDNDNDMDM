# Reproduce

1. Unzip the APKS; parse `base.apk` AndroidManifest (package
   co.strongteam.pokz, v1.11.27.1, code 25) and extract
   `assets/configfile.json` + arm64 `lib/libgojni.so` (tools expect
   `split/lib/arm64-v8a/libgojni.so` relative to the analysis work
   dir; adjust paths if needed).
2. `tools/parse_pcln.py` lists the AndroidLibXrayLite functions;
   `tools/scan_refs.py` / `tools/disasm.py` (capstone) show CU
   building the POST + hash and Encrypt/decrypt/EO/DO referencing the
   two .rodata passwords with Argon2id m=1024.
3. Decoder self-tests: `RY_Tunnel_Lite.py --self-test` and
   `RY_Tunnel_Lite_archivos.py --self-test` (asset Version 1.01,
   13/495; round-trips OK).
4. Live: `RY_Tunnel_Lite.py --url --workers 4 -o out.json` (POST
   hash=xsandokUpdatex; summary on stderr: Version 1.26, 15/500, 130
   envelopes, 0 failed at validation time; counts move server-side).
5. `test_ry_tunnel_lite.py` in the app dir: 7 synthetic tests.
