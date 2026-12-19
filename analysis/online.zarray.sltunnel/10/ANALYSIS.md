# SL Tunnel 10.0.0 — análisis

- Paquete `online.zarray.sltunnel`, versionName 10.0.0,
  versionCode 10 (el `_3_` del nombre del .apks no es el
  versionCode), minSdk 24, targetSdk 37, compileSdk 37,
  aplicación PairIP (licencia), tema SentinelTunnel.
- APKS `SL_Tunnel_10.0.0_3_d6ra.apks` SHA-256
  `740b34d68e02d8f3cc0752f0be3f4e5d52eedec7325dab4158dd15e7efb89463`
  (46.061.999 B; base + splits arm64/es/xhdpi); base.apk SHA-256
  `c95a5ddffa63dcd1f855e7bd38a7a63951c2bb2071141136aadea1939ddd875f`.
- Hermana de Sentinel Tunnel (`online.zarray.sentineltunnel`,
  mismo operador, código SentinelTunnelApp reutilizado), app
  distinta: SSH/SSL/OpenVPN/SSL-OVPN/DNSTT/Hysteria2/Xray,
  Compose, Firebase Messaging, OneSignal, ads. Sin
  `libvpscrypto.so`: la firma v3 es Kotlin en
  `VpsConfigProvider` (classes5.dex).
- Existencia previa (CAT 147, head `82ed393e`, árbol de 8.784
  entradas + overlay CAT 147): app nueva — sin tarjeta,
  supplied, icono ni decoder (0 coincidencias
  sltunnel/zarray.sltunnel; solo ASL Tunnel y Sentinel Tunnel).
- Catálogo: GET firmado
  `https://api.zarray.online:2096/api/v3/configs/{tipo}` x8
  (version, ssh, ssl, ssl_ovpn, openvpn, hy2, xray, dnstt).
  Firma `X-Api-Key`/`X-Timestamp`/`X-Nonce`/`X-Signature`
  HMAC-SHA256, UA `SentinelTunnel/1.0`. Sobre
  `{data,iv,v:1}` AES-256-GCM → JSON en claro. En vivo
  2026-12-18: 8/8 HTTP 200, version 5.7.
- Archivo/texto: sin sufijo propio (no exporta/importa
  archivos; custom en JSON interno `custom_*_configs.json`,
  sin intent-filter ni SAF) y sin esquema propio (pega
  `vless://`/`vmess://`/`trojan://`/`ss://` estándar). Perfil
  OpenVPN interno SLOV v1 (`assets/client.ovpn.enc`,
  `resolved_ovpn/profile_*.bin`): `SLOV`+0x01+IV12+
  AES-256-GCM con AAD cabecera, clave r XOR s.
- AppCheck/Play Integrity: `executeSignedRequest` puede mandar
  `X-Firebase-AppCheck`, pero `fetchDecryptedConfig` pasa
  token `null` siempre y no hay SDK de App Check/Integrity en
  uso; el servidor responde 200 completo solo con firma (a
  diferencia del v2 de Sentinel, 401 sin token). No es
  solo-local; Pedro no tiene que enviar el catálogo por el
  canal.
- Nube: sin ruta cloud de configs (Firebase/OneSignal solo
  mensajería).
