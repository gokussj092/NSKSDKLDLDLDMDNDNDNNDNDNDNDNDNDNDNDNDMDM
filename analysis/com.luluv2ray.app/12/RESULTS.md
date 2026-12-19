# LU LU V2RAY VPN 1.0.12 — resultados

- Catálogo vivo completo (2026-12-19, dos GET idénticos):
  Version 1.134, 53 Servers, 72 Networks, 0 SSLNetworks,
  escaneo genérico recursivo 261/261 campos abiertos, 0 sellados.
  JSON de resultado solo datos: se retiran IDs de anuncios
  (`banner_ad`/`interstitial_ad`/`rewarded_ad`/`rewarded_int_ad`/
  `app_open_ad`) y APIs `update_api`/`auth_api`/`notice_api`;
  todo lo demás se conserva.
- Asset incluido `res/raw/servers.js`: Version 1.190, 22 Servers,
  59 Networks, 177/177 campos, 0 sellados, mismo método.
- Archivo/texto: verificado sintético (round-trip `.luluv2ray` con
  y sin password, puertas `PASSWORD_REQUIRED`/`AUTH_FAILED`,
  `luluv2raytweak://`, JSON en claro, sellado reportado). Falta
  muestra real `.luluv2ray` exportada y enlace
  `luluv2raytweak://` real.
- Nube: no existe ruta cloud de configs que conectar.
- Play Integrity: presente pero desactivado; el catálogo no está
  gateado ni es solo local. Pedro no tiene que enviarlo por canal.
- Estado staging: CONNECTED; sin push, sin deploy, sin bump de
  CATALOG_VERSION.
