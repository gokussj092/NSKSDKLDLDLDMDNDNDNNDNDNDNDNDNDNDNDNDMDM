# Tour VPN 1.4 — resultados

- Catálogo vivo completo (2026-12-18, dos GET idénticos):
  Version 1.0.167, 8 Servers, 211 Networks, 0 SSLNetworks,
  escaneo genérico recursivo 533/533 campos abiertos, 0 sellados.
  JSON de resultado solo datos: se retiran IDs de anuncios
  (`banner_ad`/`interstitial_ad`/`rewarded_ad`/`rewarded_int_ad`/
  `app_open_ad`) y APIs `update_api`/`auth_api`/`notice_api`;
  todo lo demás se conserva.
- Asset incluido `res/raw/servers.js`: Version 1.0.72, 2 Servers,
  4 Networks, abre completo con el mismo método.
- Archivo/texto: verificado sintético (round-trip `.tour` con y
  sin password, puertas `PASSWORD_REQUIRED`/`AUTH_FAILED`,
  `tourtweak://`, JSON en claro, sellado reportado). Falta
  muestra real `.tour` exportada y enlace `tourtweak://` real.
- Nube: no existe ruta cloud de configs que conectar.
- Play Integrity: presente pero desactivado; el catálogo no está
  gateado ni es solo local. Pedro no tiene que enviarlo por canal.
- Estado staging: CONNECTED; sin push, sin deploy, sin bump de
  CATALOG_VERSION.
