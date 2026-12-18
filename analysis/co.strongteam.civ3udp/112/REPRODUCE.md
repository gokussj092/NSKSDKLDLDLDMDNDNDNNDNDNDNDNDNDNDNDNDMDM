# Reproduce

1. Unzip the APKS; parse `base.apk` AndroidManifest (package
   co.strongteam.civ3udp, FlynetV4, code 112) and extract
   `assets/configfile.json` + arm64 `lib/libgojni.so`.
2. `tools/parse_pcln.py` (needs libgojni.so beside it) lists the
   AndroidLibXrayLite functions; `tools/disasm.py` (capstone) shows CU
   building the GET + User-Agent and Encrypt/EO/DO referencing the two
   .rodata passwords with Argon2id m=8192.
3. Decoder self-tests:
   `FlyNet_VPN.py --self-test` and `FlyNet_VPN_archivos.py --self-test`
   (asset Version 1.01, 13/176; round-trips OK).
4. Live: `FlyNet_VPN.py --url --workers 8 -o out.json` (GET with the app
   User-Agent; summary on stderr: Version 2.19, 15/232, 699 envelopes,
   0 failed at validation time; counts move server-side).
5. `test_flynet_vpn.py` in the app dir: 7 synthetic tests.
