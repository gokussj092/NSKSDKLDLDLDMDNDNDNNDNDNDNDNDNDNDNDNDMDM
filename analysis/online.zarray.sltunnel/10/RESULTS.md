# SL Tunnel 10.0.0 — resultados

- Catálogo vivo completo (2026-12-18, 8/8 tipos HTTP 200):
  version 5.7 (updated 2026-01-15), ssh 11 entradas/44
  servidores, ssl 24/24, ssl_ovpn 26/78, openvpn 26/96, hy2
  1/5, xray 17/85, dnstt 25/25; total 130 entradas / 357
  servidores anidados, escaneo genérico recursivo 4382/4382
  campos hoja abiertos, 0 sellados. JSON de resultado solo
  datos: sin IDs de anuncios ni APIs de descarga en el
  catálogo; entradas openvpn/ssl_ovpn con
  `ovpnProfileTemplate` (asset SLOV descifrado, 8339 B).
- Archivo: sin sufijo registrable (la app no produce archivos
  de config; nada que pedir como muestra real). Perfil SLOV:
  asset real `client.ovpn.enc` descifrado completo +
  round-trip sintético y tamper detectado.
- Texto: sin esquema propio; enlaces estándar
  vless/vmess/trojan/ss sintéticos OK, ya genéricos. Sin
  enlace real que pedir de un esquema propio.
- Nube: no existe ruta cloud de configs que conectar.
- AppCheck/Play Integrity: no gatea (token null en el cliente,
  200 solo con firma). Pedro no tiene que enviarlo por canal.
- Estado staging: CONNECTED; sin push, sin deploy, sin bump de
  CATALOG_VERSION.
