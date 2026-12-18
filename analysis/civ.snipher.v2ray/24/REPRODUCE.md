# Reproducir — Aura Net VPN v1.11.06.4 (24)

1. Extraer `.apks`: base.apk + split_config.arm64_v8a.apk.
2. Manifiesto binario: paquete civ.snipher.v2ray, código 24,
   v1.11.06.4, `.aura` application/x-aura, esquema v2rayng.
3. libgojni.so: pclntab 0x13fde60; funciones AndroidLibXrayLite
   CU/Encrypt/decrypt/EO/DO; URL .rodata 0x36d25f, hash 0x349297,
   claves .rodata 0x365dfa/0x365e1a (literales solo en codec.py).
4. Vivo: POST https://strongteam.co/api/auranetv2/ body
   hash=xsandokUpdatex, UA Go-http-client/1.1; decodificar con
   codec.py --stdin / --summary.
5. Asset: codec.py --input configfile.json --summary.
