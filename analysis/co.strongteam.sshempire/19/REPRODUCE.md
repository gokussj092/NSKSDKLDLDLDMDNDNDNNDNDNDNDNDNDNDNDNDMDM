# Reproduce

```sh
# bundle: base.apk + split_config.arm64_v8a.apk (+ es/xhdpi splits)
# manifest: package co.strongteam.sshempire, versionCode 19,
#   versionName "v1.7", .bottle application/x-bottle, v2rayng scheme
# libgojni.so (split arm64): .gopclntab 0x411960, .text VA 0xf2dda0
#   (file off 0xf29da0), .rodata VA=off; scan AndroidLibXrayLite
#   CU/Encrypt/decrypt/EO/DO string refs (tools/)
python3 Bottle_Tunnel_VIP.py --url --fields-partial --workers 4 -o catalog.json
#   ^ HTTP 404 on 2026-12-18 (DOWNLOAD_FAILED); re-check before CONNECTED
python3 Bottle_Tunnel_VIP.py configfile.json --fields-partial --workers 4
python3 Bottle_Tunnel_VIP.py --self-test
python3 Bottle_Tunnel_VIP_archivos.py --self-test
python3 test_bottle_tunnel_vip.py
```

Field decoding needs argon2-cffi + PyCryptodome (fast path); the
outer envelope also opens with pure stdlib (slow at Argon2id
m=8192 KiB).
