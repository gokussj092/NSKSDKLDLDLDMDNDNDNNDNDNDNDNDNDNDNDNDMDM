# Tour VPN 1.4 — análisis

- Paquete `com.najdev.tourvpn`, versionName 1.4, versionCode 4
  (el `_1_` del nombre del .apks no es el versionCode), minSdk 32,
  targetSdk 36, compileSdk 36, aplicación PairIP (licencia).
- APKS `Tour_VPN_1.4_1_l375.apks` SHA-256
  `4c833ae8b049eafc398fbb42a8bfce906e827afbcd4cc1af20cb8a15cfddbc28`
  (49.582.147 B; base + splits arm64/es/xhdpi); base.apk SHA-256
  `9a55ba509bb4952e7632257cde8a95fbd61dfb9ad3c77f54d263c8a29fd9c1ba`.
- Familia alinajdev (`alinajdev.javacodez.vpn.*`), núcleo
  V2Ray/OpenVPN/SSH/Hysteria2/OpenConnect, MMKV, Firebase
  Messaging, ads. Cadenas ofuscadas con LSParanoid
  (`Deobfuscator$RajaBossV2ray$app.getString(long)`), deofuscadas
  reimplementando `DeobfuscatorHelper`/`RandomHelper`.
- Existencia previa (CAT 146, head `889a4f93`, árbol CAT 145 de
  8.679 entradas + overlay CAT 146): app nueva — sin tarjeta,
  supplied, icono, decoder ni ruta `.tour`/`tourtweak://`
  (0 coincidencias tour/najdev en árbol y overlay).
- Catálogo: la app (`defpackage.fr0`, HttpURLConnection GET,
  `UpdateUrl.resolve`) pide
  `https://kohinurvipvpn.xyz/api/app?json=2b8ef1b8311058d80c49` y
  guarda el cuerpo en `files/Servers_v3.js`. En vivo 2026-12-18:
  200 dos veces, 422.836 B, mismo SHA-256
  `869f3c18575f849491a5798f9403c37eb969ad242d4d1f78baa071625490640b`.
  El asset `res/raw/servers.js` es el mismo sobre (Version 1.0.72).
- Método: cuerpo `S1.` + firma RSA-2048 SHA256withRSA
  (`SecureSig`, verificada) + payload BAES (hex A-P de Base64 de
  `RBG1` + IV 12 B + AES-256-GCM; clave SHA-256 de
  SALT + genUser + hex(CFG_PASS)) + campos internos XXTEA
  TeaBase64 (clave `ng#7b3f9fb1e09a`).
- Archivo/texto: `.tour` = `TOURUX1:`/`TOURUX1P:` + BAES
  (UserExport, fmt 2; intent-filter `.*\.tour` +
  `application/tour`); actualización offline `.js`/`.rj` = sobre
  `S1.` (sufijo genérico no registrado); texto
  `tourtweak://<Base64url JSON>` compartido/importado por pegado
  en CustomSetupActivity. Sin ruta cloud de configs (Firebase
  solo mensajería/analítica).
- Play Integrity: SDK presente y `fr0` intenta mandar
  `X-Integrity-Token` + `X-App-Sig`/`X-App-Pkg`/`X-App-Ver`/
  `X-Install-Id`, pero `PlayIntegrity.isEnabled()` es false
  (CLOUD_PROJECT_NUMBER 0) y el servidor responde 200 completo
  sin ninguna cabecera. No es solo-local; Pedro no tiene que
  descargar ni enviar el catálogo por el canal.
