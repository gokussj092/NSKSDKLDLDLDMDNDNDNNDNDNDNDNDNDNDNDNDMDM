# Reproduce

```sh
# bundle: base.apk + split_config.arm64_v8a.apk (+ es/xhdpi splits)
# manifest: package co.strongteam.jimztahudp, versionCode 34,
#   versionName "Hassi v4", .htv application/x-htv, v2rayng scheme
# libgojni.so (split arm64): .gopclntab 0x410dd0, .text VA 0xf2c000
#   (file off 0xf28000), .rodata VA=off; scan AndroidLibXrayLite
#   CU/Encrypt/decrypt/EO/DO string refs (tools/)
python3 Hassi_Tunnel_VPN.py --url --fields-partial --workers 4 -o catalog.json
python3 Hassi_Tunnel_VPN.py --self-test
python3 Hassi_Tunnel_VPN_archivos.py --self-test
python3 test_hassi_tunnel_vpn.py
```

Field decoding needs argon2-cffi + PyCryptodome (fast path); the outer
envelope also opens with pure stdlib (slow at Argon2id m=8192 KiB).
