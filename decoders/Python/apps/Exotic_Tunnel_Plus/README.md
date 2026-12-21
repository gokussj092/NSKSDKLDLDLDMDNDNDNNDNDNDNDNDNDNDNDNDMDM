# Exotic Tunnel Plus 1.8 — SP-DECODE

App `dev.rlb.bestsoft.exotictunnel` 1.8 (code 18), familia RENZ, nueva y
distinta de ExoticFast VIP. CAT 164, sin desplegar.

- `Exotic_Tunnel_Plus.py` — catálogo vivo `tigervipfastvpn.xyz/api/app`
  con token solo en env `SPDECODE_EXOTIC_TUNNEL_PLUS_CATALOG_TOKEN` (secretQuery, nunca en git).
  Verificado 2026-12-20 con dos cuerpos preservados idénticos:
  Version 17.7, 7 Servers, 8 Networks, 93/93 sobres abiertos,
  0 sellados. Bundled Version 1.0, 1/1. Re-fetch fresco desde el
  entorno de análisis devolvió empty reply; verificar en producción
  tras instalar el token.
- `Exotic_Tunnel_Plus_archivos.py` — texto `exotictunnelplus://` y
  archivo de actualización `.js`/`.rj` (mismo sobre modo 0). `.js`
  genérico no se registra; `.rj` reintenta tras ExoticFast;
  `.exotictunnelplus` es el portador registrado. Falta muestra real.
- Sin cloud de configs (auth solo de cuenta). Solo stdlib.
