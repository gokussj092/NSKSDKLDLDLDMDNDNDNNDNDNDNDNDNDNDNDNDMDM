# MSY VPN CUSTOM 11.4.6 (com.msyvpn.custom, code 156)

- APKS `MSY_VPN_CUSTOM_11.4.6_14_fwdh.apks` SHA-256
  `dc89a013aa9ac7d782b27015e8c789b6420d238d9d7c981d9bdb164e120e47d8`
  (base + splits es/xhdpi; base.apk 5.023.090 B SHA-256
  `b603b9bcacd961500d298884c32a5a327d704314ee0cf147334867db0ab3fbd4`).
- Manifest: versionName 11.4.6, versionCode 156, minSdk 32,
  targetSdk 36, label MSY VPN CUSTOM, Application pairip,
  actividades `com.msyvpn.lite.MainActivity/ConfigActivity/
  ShareActivity`, solo MAIN/LAUNCHER (sin intent de archivo/texto).
- Un `classes.dex`, 0 `.so`. Sin Play Integrity (0 referencias a
  IntegrityManager); pairip es license check, no gatea el catálogo.
- Misma sal/método que MSY VPN Tunnel 11.4.1/151 (`com.stunnel.dev`,
  tarjeta `msy-vpn`): GET plano sin auth, `nonce(12)+AES-128-GCM`,
  clave `SHA-256(sal)[:16]`. Actualización de tarjeta, no app nueva.
- Novedades: `z_fi`/`z_rr` fdns; vivo v97 con transporte `udpx`
  (build 157) que la 156 descarta y el decoder conserva.
- Archivo/texto: sin extensión ni esquema propios; JSON por
  portapapeles. `.msy` registrado es AR Pro/MSY, otra app.
- Nube: comunidad `/v1/cfg` + API de cuenta `/v1/acc/*` con Bearer
  uid.secret de dispositivo (`acc_uid`/`acc_secret_enc`): no
  conectada; blob de comunidad descifrable si se suministra.
