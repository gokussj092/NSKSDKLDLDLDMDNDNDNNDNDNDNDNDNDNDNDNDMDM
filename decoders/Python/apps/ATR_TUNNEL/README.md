# ATR TUNNEL 1.3 (dev.speedx.vip.vip)

Familia RENZ (`renz.javacodez.vpn`). Integrada en CAT 168
(2026-12-22, sin desplegar).

- Catálogo live: `GET https://habibipro.xyz/api/app` con token en
  el parámetro `json`, solo vía env
  `SPDECODE_ATR_TUNNEL_CATALOG_TOKEN` (secretQuery) y ZIP privado;
  nunca en git/chat. Verificado fresco: HTTP 200, 982636 B,
  Version 2.1.79, 31 servidores, 1035 redes, 17187 hojas,
  6343 campos abiertos, 0 sellados.
- Modo 0: Base64 → AES-128-CBC (SHA-256(seed)[:16], IV fijo) →
  XXTEA custom (delta 0x7a56d3e1), sin desplazamiento.
- Modo 1: Threefish-256 tweak (n, n*192) → AES-128-CBC HKDF.
- Modo 2: portador invisible Unicode → XXTEA → AES-256-CBC
  (PBKDF2 100000, IV prefijo) para Username/Password.
- Texto `atrtunnel://`, archivo actualización `.js`/`.rj`
  (genéricos, no se adivinan; portador `.atrtunnel` registrado).
  Round-trip sintético verificado; falta muestra real.
- Cloud `zam://` NO conectada: exige el token de GitHub
  incrustado en el APK, que no se usa ni se publica, y falta un
  enlace real para verificarla.
- Forense: INSEGURA — ver
  `analysis/dev.speedx.vip.vip/13/ANALYSIS.md`.
