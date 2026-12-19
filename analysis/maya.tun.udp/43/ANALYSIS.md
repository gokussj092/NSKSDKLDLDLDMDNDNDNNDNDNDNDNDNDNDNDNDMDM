# MAYA TUN PRO 43.0 (43) — análisis / revalidación 2026-12-18

- Paquete `maya.tun.udp`, versionName 43.0, versionCode 43
  (manifest binario), minSdk 23, targetSdk 36, compileSdk 36.
- APKS `MAYA_TUN_PRO_43.0_2_1rff.apks`, 47.399.787 B, SHA-256
  `a089aa6d3fe4713fe5a9e9875c86c2102204bb069598d6cb76512729d6a92f74`
  (base + splits arm64/es/xhdpi); base.apk SHA-256
  `bef35f5113f9559278f16c0ef588ab83b7839b035e30a616cb9bb53f00de02f1`.
- **REPETICIÓN revalidada**: la misma build ya estaba integrada en
  CAT 147 (tarjeta `maya-tun-pro`, `.maya`, `maya://`, icono,
  decoder `Maya_Tun_Pro/`). Sin rotación de material: las claves
  XTS/`maya` integradas abren el catálogo incluido de esta build
  completo. Conteos sin cambio (188/334/112/124).
- Familia NoobDev (`com.noobdev.vpn.*`, `NoobCrypt` nativo en
  `libovpn3.so`). Intent-filter `pathPattern .*\.maya`; sin
  intent-filter de esquema `maya://` (importación por pegado).
- Sin puerta Play Integrity en la descarga del catálogo (GET plano
  histórico, sin token); no es solo-local gateado.

## Método

- Catálogo: Base64 → AES-256-XTS (tweak = primeros 16 B, CTS),
  clave de 64 B del `.rodata` nativo → JSON `Version/Servers/Tweaks`.
- Campos internos: escaneo genérico recursivo sin whitelist,
  modo 0 AES-256-GCM / modos 1-4 AES-256-CBC, clave `maya` de
  32 B. Sellado futuro queda codificado + `decryptionStatus`.
- `.maya`: Base64 → AES-256-CBC (IV prefijo) → JSON + escaneo.
- `maya://`: ChaCha20-Poly1305 (nonce12+ct+tag16) sobre los bytes
  `.maya`.
- Resultado solo-datos: fuera `DefUpdateURL`, `updater` y IDs de
  anuncios (`Banner_ID`, `Interstitial_ID`, `RewardAd_ID`,
  `RewardInter_ID`, `AppOpenAd`).
- Decoder stdlib puro (antes `cryptography` + `_noobcrypt`).
- Icono `res/mipmap-xxxhdpi-v4/ic_launcher.png` 192×192, bytes
  exactos, SHA-256 `a0274ae3…ce31b2`.
