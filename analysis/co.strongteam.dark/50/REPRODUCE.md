# Reproduce

```sh
# bundle: base.apk + split_config.arm64_v8a.apk (+ es/xhdpi splits)
# manifest: package co.strongteam.dark, versionCode 50, v1.11.23.1, .strong
# libgojni.so (split arm64): Go pclntab 0x13fbb00, .text VA 0x522100;
# scan AndroidLibXrayLite CU/Encrypt/decrypt/EO/DO string refs (tools/)
python3 StrongHold_VPN_Dark.py --url --fields-partial --workers 4 -o catalog.json
python3 StrongHold_VPN_Dark.py --self-test
python3 StrongHold_VPN_Dark_archivos.py --self-test
python3 test_stronghold_vpn_dark.py
```

Field decoding needs argon2-cffi + PyCryptodome (fast path); the
outer envelope also opens with pure stdlib (slow at Argon2id
m=1024 KiB).
