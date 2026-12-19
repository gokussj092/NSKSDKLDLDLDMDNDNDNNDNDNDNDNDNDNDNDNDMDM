# MK Tunnel VPN 1.0.25 — análisis

- Paquete `com.mktunnel.vpn`, versionName 1.0.25, versionCode 25,
  minSdk 32, targetSdk 36, compileSdk 36, aplicación PairIP
  (licencia). Flutter (Dart 3.12.1, `libapp.so`) con núcleos
  nativos Go/OpenVPN/DNSTT; actividad/servicio
  `com.example.sensei_tunnel.*`. Sin intent-filter de archivo ni
  de esquema propio en el manifest.
- APKS `MK_Tunnel_VPN_1.0.25_1_235o.apks` SHA-256
  `2ec234d47da3bc8c9630d81f2a68122467eb72adc310dee963262bcab6fc1631`
  (43.730.750 B; base + splits arm64/es/xhdpi); base.apk SHA-256
  `551559819b8fd51d4ee6c658d124288f2d6dc0772275c8bc48f90d44d29c43ae`.
- Existencia previa (CAT 147, head `82ed393e`, 188/334/112/124):
  app nueva — sin tarjeta, supplied, icono, decoder ni ruta
  `.xtun`/`MKCONFIG::`/`XTUN::` en el árbol ni en el overlay
  CAT 147. MKK Hyper VPN es otra app distinta.
- Catálogo vivo JSON en claro en `mktunnelvpn.xyz` (la app manda
  `X-API-KEY`, pero el servidor responde 200 completo también sin
  ninguna cabecera; verificado 2026-12-18):
  `GET /api/v1/config/sync` (`config_version` 1.2.93, servers
  all 1/ovpn 0/ssh_ws 0/v2ray 1/slowdns 0, `preset_configs` [] y
  `dns_modes` [] en vivo, 1.875 B, hash variable por `load`) +
  `GET /api/v1/networks/local?country=BD` (total 2 redes
  dinámicas, 795 B, SHA-256
  `ee5501c955455462c0ea7cc8da92d2efa3aa6316d5453c83193b150fb975605a`).
  El parámetro es `country`, no `country_code`; el servidor
  genera 2 redes por país y sin parámetro usa BD.
  `POST /api/v1/init` solo devuelve tiempo/ads, no catálogo.
- Presets locales: el snapshot Dart trae 73 ids de presets
  (`bd_*`/`ksa_*`/`vip_*`/`ssh_*`…) y `preset_configs` vivo viene
  vacío; son solo-locales y no se pudieron extraer del snapshot
  Dart 3.12 sin decompilador compatible. Parcial honesto en
  `decryptionStatus`; para tenerlos en claro, exportar/compartir
  esas configs desde la app (`MKCONFIG::`/`.xtun`) por el canal.
- Archivo/texto: `MKCONFIG::<Base64 JSON>` exportación sin
  bloquear/QR importada por pegado o escaneo (ejemplo en la UI
  `MKCONFIG::eyJwcm90b2NvbCI...`); `.xtun`/`XTUN::` exportación
  bloqueada generada por `POST /api/v1/config/encrypt` (sobre
  `{magic:"XTUN2026", iv 16 B, data, sig hex 64}`, locks de
  HWID/servidor/payload en el meta) e importada por la app con
  `POST /api/v1/config/decrypt` — la clave vive solo en el
  servidor (backend compartido XJ Tunnel), sellado honesto sin
  red. Verificado con config sintética contra ambos endpoints
  reales.
- Nube: `/api/v1/user/custom-servers` es backup por HWID del
  usuario; sin HWID real no se conecta (GET con HWID inventado
  devuelve `[]`). `/api/custom-setup/configurations` es una
  lista pública de 1 setup, no el catálogo.
- Play Integrity: sin SDK ni cabeceras de integridad en el APK y
  el servidor no las pide; PairIP es solo licencia. El catálogo
  vivo no está gateado ni es solo-local: Pedro no tiene que
  descargar el catálogo vivo por el canal (solo los presets
  locales necesitarían exportación desde la app).
