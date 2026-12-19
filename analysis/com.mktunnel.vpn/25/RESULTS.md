# MK Tunnel VPN 1.0.25 — resultados

- Catálogo vivo CONNECTED parcial honesto (2026-12-18):
  `config_version` 1.2.93, 1 servidor (all 1/v2ray 1, mismo
  nodo), 2 redes dinámicas BD, escaneo genérico recursivo
  75/75 campos hoja abiertos tras retirar `admob`/`update_url`,
  0 sellados. Parcial solo por los presets locales del
  snapshot Dart (73 ids, `preset_configs` vivo []), reportado
  en `decryptionStatus`.
- Archivo/texto: verificado sintético (round-trip
  `MKCONFIG::`, sobre `XTUN::` sellado honesto, JSON en claro,
  campo `*_encrypted` reportado) más sobre XTUN generado por
  el endpoint real de encrypt con config sintética y
  descifrado por el endpoint real de decrypt. Falta muestra
  real `.xtun`/`MKCONFIG::` exportada por la app.
- Nube: backup por HWID (`/api/v1/user/custom-servers`) no
  conectado sin HWID real.
- Play Integrity: ausente; el catálogo vivo no está gateado ni
  es solo local. Pedro no tiene que enviar el catálogo vivo
  por el canal; solo los presets locales necesitarían
  exportación desde la app.
- Estado staging: CONNECTED; sin push, sin deploy, sin bump de
  CATALOG_VERSION.
