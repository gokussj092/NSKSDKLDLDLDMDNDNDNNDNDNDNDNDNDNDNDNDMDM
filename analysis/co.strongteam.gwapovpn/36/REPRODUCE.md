# Reproduce

```sh
# bundle: base.apk + split_config.arm64_v8a.apk (+ es/xhdpi splits)
# manifest: package co.strongteam.gwapovpn, versionCode 36,
#   versionName "v1.10.11.1", .tsm application/x-tsm, v2rayng scheme
# libgojni.so (split arm64): .gopclntab 0x13fdc60, .text VA=off
#   0x523350, .rodata VA=off 0x33da60; scan AndroidLibXrayLite
#   CU/Encrypt/decrypt/EO/DO string refs (tools/)
python3 TSM_King_PRO.py --url --fields-partial --workers 4 -o catalog.json
python3 TSM_King_PRO.py --self-test
python3 TSM_King_PRO_archivos.py --self-test
python3 test_tsm_king_pro.py
```

Field decoding needs argon2-cffi + PyCryptodome (fast path); the outer
envelope also opens with pure stdlib (slow at Argon2id m=8192 KiB).
