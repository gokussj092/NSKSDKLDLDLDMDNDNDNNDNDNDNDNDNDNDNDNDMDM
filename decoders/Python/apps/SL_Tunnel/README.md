# SL Tunnel 10.0.0 — SP-DECODE

App `online.zarray.sltunnel` 10.0.0 (versionCode 10), hermana de
Sentinel Tunnel del mismo operador. App nueva en el catálogo: sin
tarjeta, supplied, icono ni decoder en CAT 147.

- `SL_Tunnel.py` — catálogo en vivo. La app (`VpsConfigProvider`)
  pide GET firmado a
  `https://api.zarray.online:2096/api/v3/configs/{tipo}` para 8
  tipos (version, ssh, ssl, ssl_ovpn, openvpn, hy2, xray, dnstt):
  `X-Api-Key`/`X-Timestamp`/`X-Nonce`/`X-Signature`
  HMAC-SHA256, UA `SentinelTunnel/1.0`. Verificado 2026-12-18:
  8/8 HTTP 200, version 5.7, 130 entradas / 357 servidores
  anidados, escaneo genérico 4382/4382 campos hoja, 0 sellados.
  Sobre `{data,iv,v:1}` AES-256-GCM → JSON en claro. Las entradas
  openvpn/ssl_ovpn reciben `ovpnProfileTemplate` (asset
  `client.ovpn.enc` descifrado). Resultado solo datos: sin IDs de
  anuncios ni APIs de descarga.
- AppCheck/Play Integrity: el código puede mandar
  `X-Firebase-AppCheck`, pero el cliente pasa token `null` siempre
  y no hay SDK en uso; el servidor responde completo solo con la
  firma. No es solo-local; no hace falta que Pedro envíe el
  catálogo por el canal.
- `SL_Tunnel_archivos.py` — archivo/texto: sin sufijo propio
  registrable (la app no exporta/importa archivos; custom en JSON
  interno) y sin esquema propio (pega `vless://`/`vmess://`/
  `trojan://`/`ss://` estándar, ya genéricos). Abre el perfil
  SLOV v1 del asset `client.ovpn.enc` (real verificado) y JSON en
  claro. Round-trip sintético SLOV/enlaces OK.
- Sin ruta cloud de configs que conectar (Firebase/OneSignal solo
  mensajería).
- Solo stdlib. `--self-test` en ambos módulos.
