# LU LU V2RAY VPN 1.0.12 — análisis

- Paquete `com.luluv2ray.app`, versionName 1.0.12, versionCode 12,
  minSdk 24, targetSdk 36, compileSdk 36. Nombre visible
  `LU LU V2RAY VPN` (`@string/app_name`). El archivo recibido se
  llamaba `app-standard-release.apk` (sin nombre de app).
- APK 88.723.516 B, SHA-256
  `c76ec19eab86be34dd61d8f14b25cf641d92c1614b51623cd3a016a54b111aea`.
- Familia alinaj (`com.alinaj.topvpn.*`), núcleo
  V2Ray/OpenVPN/SSH/Hysteria2/OpenConnect/SlowDNS, MMKV, Firebase
  Messaging, ads. Cadenas ofuscadas con LSParanoid
  (`Deobfuscator$LULUV2RAYVPN$app.getString(long)`), deofuscadas
  reimplementando `DeobfuscatorHelper`/`RandomHelper`.
- Existencia previa (CAT 157, head `0d63c09c`, 200 apps /
  344 formatos / 125 supplied / 147 texto): app nueva — grep de
  lulu/luluv2ray/alinaj/topvpn en `CUENTA_SIN_DESPLEGAR.md` sin
  coincidencias de esta app (solo familia Tour VPN CAT 147);
  sufijo `luluv2ray` ausente de file-formats (base CAT 156).
  No es repetición; no repetir hasta build > 12.
- Catálogo: la app (`defpackage.gr0`, HttpURLConnection GET,
  `UpdateUrl.resolve`) pide
  `https://luluv2rayvpn.xyz/api/app?json=f3442758f88396d1ac9b` y
  guarda el cuerpo en `files/Servers_v3.js`. En vivo 2026-12-19:
  200 dos veces, 247.900 B, mismo SHA-256
  `16d04a92c27525f03cc976fd3d79d666e86720412fde895384dc98fd4f8f9bec`.
  El asset `res/raw/servers.js` es el mismo sobre (Version 1.190).
- Método: cuerpo `S1.` + firma RSA-2048 SHA256withRSA
  (`SecureSig`, verificada) + payload BAES (hex A-P de Base64 de
  `RBG1` + IV 12 B + AES-256-GCM; clave SHA-256 de
  SALT + genUser + hex(CFG_PASS)) + campos internos XXTEA
  TeaBase64 (clave `ng#7b3f9fb1e09a`). Material embebido solo en
  el script operativo.
- Archivo `.luluv2ray`: `RBV2UX1:`/`RBV2UX1P:` + BAES
  (UserExport fmt 2, app `rbv2`, minAppVersion 12).
- Texto `luluv2raytweak://<Base64url JSON en claro>` por pegado en
  CustomSetupActivity; sin intent-filter de esquema.
- Nube: sin esquema cloud de configs; Firebase mensajería y
  `auth_api` de login de cuenta (no conectar).
- Play Integrity presente pero desactivado (`isEnabled()` false,
  CLOUD_PROJECT_NUMBER 0); el servidor responde 200 completo sin
  cabeceras de integridad. Pedro no envía catálogo por el canal.
