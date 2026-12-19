# Tour VPN 1.4 — SP-DECODE

App `com.najdev.tourvpn` 1.4 (build 4), familia alinajdev. App nueva en
el catálogo: sin tarjeta, supplied, icono, decoder ni ruta
`.tour`/`tourtweak://` en CAT 146.

- `Tour_VPN.py` — catálogo en vivo. La app pide GET
  `https://kohinurvipvpn.xyz/api/app?json=2b8ef1b8311058d80c49` y
  guarda el cuerpo en `Servers_v3.js`. Verificado 2026-12-18: 200 dos
  veces, 422.836 B, mismo SHA-256, Version 1.0.167, 8 Servers /
  211 Networks / 0 SSLNetworks, escaneo genérico 533/533 campos
  abiertos, 0 sellados. Sobre `S1.` firmado RSA-2048 (verificado) +
  BAES (hex A-P, `RBG1` + AES-256-GCM) + campos XXTEA (TeaBase64).
  El asset `res/raw/servers.js` (1.0.72, 2/4) también abre completo.
  Resultado solo datos: se retiran IDs de anuncios y
  `update_api`/`auth_api`/`notice_api`.
- Play Integrity: presente pero desactivado (`isEnabled()` false,
  project number 0) y el servidor responde completo sin cabeceras de
  integridad/firma. No es solo-local; no hace falta que Pedro envíe
  el catálogo por el canal.
- `Tour_VPN_archivos.py` — archivo/texto: `.tour` =
  `TOURUX1:`/`TOURUX1P:` + BAES (con contraseña de usuario en el
  segundo; puertas `PASSWORD_REQUIRED`/`AUTH_FAILED`), sobre de
  catálogo `S1.` (actualización offline `.js`/`.rj`, sufijo genérico
  no registrado), JSON en claro y enlace de texto
  `tourtweak://<Base64url JSON>` que la app comparte/importa por
  pegado. Verificación sintética: falta muestra real `.tour` y
  enlace `tourtweak://` real.
- Sin ruta cloud de configs que conectar (Firebase solo
  mensajería/analítica).
- Solo stdlib. `--self-test` en ambos módulos.
