# ANALYSIS — B SHIELD NET 2.9 (29) revalidación 2026-12-18

Paquete `xyz.bshieldnet.org`, versionName 2.9, versionCode 29
(manifest binario; minSdk 23, targetSdk 36, compileSdk 36). El
`_20` del APKS recibido (`B_SHIELD_NET_2.9_20_cdhz.apks`, base +
splits arm64/es/xhdpi, 48.419.919 B, SHA-256
`1b7ad9fca3a8372bd2444cfb38a2c7855fe152a212bbfc45064c0e30919b5e4b`;
base.apk SHA-256
`27812d7f5658ff1ce269aca251f1dfb2190187a7ee6ad0330416c04d166748d2`)
no es el versionCode. **Repetición** del build ya integrado desde
CAT 99 (tarjeta `bshield-net`, `.bshield`, `bshieldnet://` /
`bshield://`): seed/IV/salt del perfil RENZ `bshield` en
`libovpn3.so` arm64 en 0x27f4a8 / 0x27f4c8 / 0x27f488, sin
rotación; actividades `renz.javacodez.vpn.activities.BSHIELDNET*`;
intent-filter `file` `.*\.bshield` + `content` en `BSHIELDNETMain`,
sin intent-filter de esquema; sin asset de catálogo (solo
`v2ray_config.json`, geoip/geosite, flags, `custom_routing_*`);
icono `res/o/co.png` 240×240, mismo arte que el icono integrado
192×192. Base: CAT 144 `cdc34918` (184 apps / 329 formatos /
108 supplied), sin cambio de conteos. Este expediente no existía
en el remoto CAT 144 pese a estar referenciado; se crea ahora.

Método RENZ perfil `bshield`: sobre modo 0
`Base64(AES-128-CBC(XXTEA(JSON+2)))` con clave
`SHA-256(KEY_SEED)[:16]` e IV fijo; campos internos modo 0,
modo 1 (Threefish-256 tweak `(i, i*64)` + AES-128 HKDF) y modo 2
(XXTEA + AES-256 PBKDF2, IV primeros 16 B). Mejora de esta
revalidación: escaneo genérico recursivo estricto en
`decoders/Python/apps/BShieldNet/codec.py` (sin whitelist, modo
por forma del sobre, padding PKCS7 + longitud XXTEA + UTF-8
imprimible validados, parecidos planos excluidos, sellados en
`decryptionStatus`). El pase laxo compartido
`renz_recursive_decrypt_main` dejaba sellado
`Networks[601].Payload` (su strip de ceros se come ceros
legítimos del cifrado modo 1); el escaneo estricto lo abre.
`.bshield` queda como override C8 y ambos esquemas como dispatch
explícito de texto, con la ruta C0 congelada como fallback.

Nube/share por código: no existe que conectar (sin esquema ni
endpoint de share en manifest/DEX; Firebase/ads no son ruta de
configs). Lo único remoto es el catálogo público.

HMAC: sin MAC/HMAC observado en archivo/catálogo/transporte/
conexión; integridad por padding + longitud XXTEA + parseo JSON.
Transporte vivo: HTTPS a raw.githubusercontent.com, GET plano
sin auth ni firma.
