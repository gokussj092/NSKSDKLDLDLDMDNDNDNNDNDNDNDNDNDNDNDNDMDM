# Reproduce

```sh
# bundle: base.apk + split_config.arm64_v8a.apk (+ es/xhdpi splits)
# manifest: package dev.vpnempire.vpn, versionCode 16, v1.6, .mtv2ray
# libgojni.so (split arm64): Go pclntab 0x411960, .text file 0xf28e70;
# scan AndroidLibXrayLite CU/Encrypt/decrypt/EO/DO string refs (tools/)
python3 MT_V2ray_PRO.py --url --fields-partial --workers 4 -o catalog.json
python3 MT_V2ray_PRO.py --self-test
python3 MT_V2ray_PRO_archivos.py --self-test
python3 test_mt_v2ray_pro.py
```

Field decoding needs argon2-cffi + PyCryptodome (fast path); the outer
envelope also opens with pure stdlib (slow at Argon2id m=8192 KiB).
