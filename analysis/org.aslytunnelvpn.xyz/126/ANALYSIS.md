# Analisis Asly Tunnel VPN v1.0.8.9/126

APKS 45.770.923 B (base+arm64/es/xhdpi), minSdk 32 targetSdk 36,
PairIP. Familia strongteam/AndroidLibXrayLite (updater.go):
CU GET strongteam.co/api/asly/aslyv1.txt UA 'Asly Tunnel VPN';
decrypt/Encrypt pw27, DO pw25, Argon2id t3 m8192 p1 + AES-256-GCM
AAD=salt, sobre Base64(salt16||nonce12||ct||tag16) sin marcador.
Claves localizadas por pclntab + ADRP/ADD en libgojni.so
(decrypt 0x1015b50, DO 0x1016480, CU 0x1018f70).
Archivo .asly: NetworkAdapter Libv2ray.encrypt(Gson(NetworkList)),
application/x-asly. Texto solo v2rayng generico; nube ninguna.
Sin Play Integrity; vivo 200 sin cabeceras.
