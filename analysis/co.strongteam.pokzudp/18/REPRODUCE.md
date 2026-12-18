# Reproduce

```sh
# bundle: base.apk + split_config.arm64_v8a.apk (+ es/xhdpi splits)
# manifest: package co.strongteam.pokzudp, versionCode 18, v18, .pti
# libgojni.so (split arm64): Go pclntab 0x411900, .text VA 0x5258a0;
# scan AndroidLibXrayLite CU/Encrypt/decrypt/EO/DO string refs (tools/)
python3 PTI_Proxy_VPN.py --url --fields-partial --workers 4 -o catalog.json
python3 PTI_Proxy_VPN.py --self-test
python3 PTI_Proxy_VPN_archivos.py --self-test
python3 test_pti_proxy_vpn.py
```

Field decoding needs argon2-cffi + PyCryptodome (fast path); the outer
envelope also opens with pure stdlib (slow at Argon2id m=8192 KiB).
