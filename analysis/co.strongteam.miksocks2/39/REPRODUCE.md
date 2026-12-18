# Reproduce

```sh
unzip Fix_Tunnel_VPN_v3.01_26_f3xq.apks   # base.apk + splits
# manifest: package co.strongteam.miksocks2, versionCode 39, v3.01, .fix
# libgojni.so (split arm64): Go pclntab 0x411900, text VA 0xf2d920;
# scan AndroidLibXrayLite CU/Encrypt/decrypt/EO/DO string refs (tools/)
python3 Fix_Tunnel_VPN.py --url --fields-partial --workers 4 -o catalog.json
python3 Fix_Tunnel_VPN.py --self-test
python3 Fix_Tunnel_VPN_archivos.py --self-test
python3 test_fix_tunnel_vpn.py
```

Field decoding needs argon2-cffi + PyCryptodome (fast path); the outer
envelope also opens with pure stdlib (slow at Argon2id m=8192 KiB).
