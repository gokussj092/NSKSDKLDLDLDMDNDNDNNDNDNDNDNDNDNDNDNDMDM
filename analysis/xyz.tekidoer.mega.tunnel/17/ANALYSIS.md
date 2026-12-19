# MegaTunnel 1.17.1 (code 17) — analisis

- Paquete `xyz.tekidoer.mega.tunnel`, versionName 1.17.1, versionCode 17
  (el `_28_` del APKS no es el versionCode), minSdk 23, targetSdk 36.
- APKS SHA-256 `360e9771...e246`; base.apk `1edf375b...cad1` (misma base
  que la integracion historica de catalogo, PR #96).
- Familia Tekidoer (SSH/OpenVPN/V2Ray/Hysteria/DNSTT). PairIP presente,
  pero el GET del catalogo responde sin auth/integridad; sin Play
  Integrity en la ruta del catalogo. No es catalogo solo-local.
- Ya existia en CAT 148: tarjeta `megatunnel` remote `megatunnel`,
  decoder de catalogo e icono. Faltaban archivo `.mega` y texto
  `mega-tun://` (antes no certificados por falta de muestra).
- Strings ofuscados `C1682lA(long[])`: semilla java.util.Random + XOR
  nextLong() little-endian (segundo next(32) con signo).
- Catalogo: G2.updater -> GitHub raw MegaTunnel.js; Base64(nonce12 ||
  AES-256-GCM || tag16), clave G2.confpass rellenada a 32 B, sin AAD.
  Campos Base64+XOR PW.DEFAULT_KEY (PW.a/b, MainActivity.W4).
- Archivo/texto: C0965cf exporta `mega-tun://` + Base64(nonce12 ||
  AES-256-GCM clave Y7 || tag16) -> JSON de perfil; C2232tn importa;
  xSaved* en doble Base64 (Z7.a/b) salvo xSavedProxyPort.
- HMAC: el sobre GCM autentica integridad del catalogo/archivo (tag
  verificado antes de interpretar JSON). No hay HMAC de transporte mas
  alla de HTTPS ni evidencia de autenticacion de conexion VPN en esta
  ruta; desconocido/no aplica al decoder.
- Nube: sin ruta cloud de configs (Firebase/OneSignal solo
  mensajeria/analytics).
