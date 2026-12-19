# LU LU V2RAY VPN 1.0.12 — SP-DECODE

App `com.luluv2ray.app` 1.0.12 (build 12), familia alinaj
(`com.alinaj.topvpn.*`). App nueva en el catálogo: sin tarjeta,
supplied, icono, decoder ni ruta `.luluv2ray`/`luluv2raytweak://`
en CAT 157.

- `LuLu_V2Ray_VPN.py` — catálogo en vivo. La app pide GET
  `https://luluv2rayvpn.xyz/api/app?json=f3442758f88396d1ac9b` y
  guarda el cuerpo en `Servers_v3.js`. Verificado 2026-12-19: 200 dos
  veces, 247.900 B, mismo SHA-256, Version 1.134, 53 Servers /
  72 Networks / 0 SSLNetworks, escaneo genérico 261/261 campos
  abiertos, 0 sellados. Sobre `S1.` firmado RSA-2048 (verificado) +
  BAES (hex A-P, `RBG1` + AES-256-GCM) + campos XXTEA (TeaBase64).
  El asset `res/raw/servers.js` (1.190, 22/59, 177/177) también abre
  completo. Resultado solo datos: se retiran IDs de anuncios y
  `update_api`/`auth_api`/`notice_api`.
- Play Integrity: presente pero desactivado (`isEnabled()` false,
  project number 0) y el servidor responde completo sin cabeceras de
  integridad. No es solo-local; no hace falta que Pedro envíe el
  catálogo por el canal.
- `LuLu_V2Ray_VPN_archivos.py` — archivo/texto: `.luluv2ray` =
  `RBV2UX1:`/`RBV2UX1P:` + BAES (con contraseña de usuario en el
  segundo; puertas `PASSWORD_REQUIRED`/`AUTH_FAILED`), sobre de
  catálogo `S1.` (actualización offline `Servers_v3.js`, sufijo
  genérico no registrado), JSON en claro y enlace de texto
  `luluv2raytweak://<Base64url JSON>` que la app comparte/importa por
  pegado. Verificación sintética: falta muestra real `.luluv2ray` y
  enlace `luluv2raytweak://` real.
- Sin ruta cloud de configs que conectar (Firebase solo
  mensajería/analítica; `auth_api` es login de cuenta).
- Solo stdlib. `--self-test` en ambos módulos.
