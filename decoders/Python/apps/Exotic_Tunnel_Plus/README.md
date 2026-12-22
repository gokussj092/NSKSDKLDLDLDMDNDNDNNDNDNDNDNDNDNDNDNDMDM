# Exotic Tunnel Plus 1.8 — SP-DECODE

App `dev.rlb.bestsoft.exotictunnel` 1.8 (code 18), familia RENZ, nueva y
distinta de ExoticFast VIP. CAT 164.

- `Exotic_Tunnel_Plus.py` — catálogo vivo `exoticfastvip.xyz/api/app`
  con token solo en env `SPDECODE_EXOTIC_TUNNEL_PLUS_CATALOG_TOKEN` (secretQuery, nunca en git).
  Corregido 2026-12-21: el literal `tigervipfastvpn.xyz` del DEX es un
  señuelo muerto; la descarga real (`yp.onPostExecute`, URL ofuscada)
  usa `exoticfastvip.xyz` con un token distinto, sin fallback. Fetch
  fresco verificado 2026-12-21: 11.480 B, Version 17.7, 7 Servers,
  8 Networks, 253 hojas, 0 sellados. Bundled Version 1.0, 1/1.
- `Exotic_Tunnel_Plus_archivos.py` — texto `exotictunnelplus://` y
  archivo de actualización `.js`/`.rj` (mismo sobre modo 0). `.js`
  genérico no se registra; `.rj` reintenta tras ExoticFast;
  `.exotictunnelplus` es el portador registrado. Falta muestra real.
- Sin cloud de configs (auth solo de cuenta). Solo stdlib.
