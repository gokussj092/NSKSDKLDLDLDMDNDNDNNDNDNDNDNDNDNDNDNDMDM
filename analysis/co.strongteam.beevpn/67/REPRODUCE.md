# Reproduce

1. Unzip the APKS; `jadx --no-src` on base.apk for the manifest
   (package/version/.bee intent), extract `assets/configfile.json`
   and `lib/arm64-v8a/libgojni.so` from the arm64 split.
2. Confirm endpoint/hash: xref the `beevpnnew` URL string in
   libgojni.so (`tools/xref.py`), disassemble CU around it; the hash
   string reference carries length 15 (`xsandokUpdatexx`).
3. `tools/extract_keys.py <libgojni.so> <configfile.json> <live.b64>`
   scans .rodata candidates and writes the K1/K2 that verify the GCM
   tags to files (never prints them).
4. Live: `Bee_VPN.py --url https://strongteam.co/api/beevpnnew/
   --fields-partial --workers 4` (script POSTs the exact form).
5. Tests: `python -m pytest decoders/Python/apps/Bee_VPN/test_bee_vpn.py`
   (fast path argon2-cffi + PyCryptodome for field tests).
