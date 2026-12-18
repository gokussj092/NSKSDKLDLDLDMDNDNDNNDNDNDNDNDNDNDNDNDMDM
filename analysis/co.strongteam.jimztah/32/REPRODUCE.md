# Reproduce

```sh
# bundle: base.apk + split_config.arm64_v8a.apk (+ es/xhdpi splits)
# manifest: package co.strongteam.jimztah, versionCode 32,
#   versionName "BigBoss_3", .big application/x-big, v2rayng scheme
# libgojni.so (split arm64): .gopclntab file off 0x13f5120,
#   .text VA 0x5242c0 (file off 0x5202c0), .rodata VA=off;
#   AndroidLibXrayLite EO/DO only (tools/parse_pcln.py, disasm.py)
# dex: classes3.dex MainActivity onResume Volley GET
#   https://strongteam.co/api/bigboss/?appcode=<Version double>
#   (tools/dexscan.py, dexdis.py) -> HTTP 404 verified 2026-12-18
python3 Big_Boss_VPN.py configfile.json --fields-partial --workers 4 -o catalog.json
python3 Big_Boss_VPN.py --self-test
python3 Big_Boss_VPN_archivos.py --self-test
python3 test_big_boss_vpn.py
```

Field decoding needs argon2-cffi + PyCryptodome (fast path,
Argon2id m=65536 KiB p=4, ~0.85 s/envelope); the outer envelope also
opens with pure stdlib (slow at m=65536 KiB).
