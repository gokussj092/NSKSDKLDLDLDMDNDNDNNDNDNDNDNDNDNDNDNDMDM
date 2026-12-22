# Resultados

- Vivo 2026-12-22: HTTP 200, 24272 B, SHA-256
  b20e97ec4b67b732fb39e331ce690a8033a309f2f3216f7dc773eb1b0244501e.
  v2.2.2, 3 servidores, 17 tweaks, 248 campos abiertos, 0 sellados,
  7 vacíos, 17 Flag en claro. Completo, sin (Parcial).
- Semilla: v1.0.1, 1/1, 29 campos, 0 sellados.
- `.sup`: sintético verificado (24 campos, 0 sellados), sufijo
  compartido con Click Tunnel. Falta muestra real exportada.
- Texto: mismo cuerpo Base64 sin prefijo propio; QR no verificado.
- Nube `sup://`: broker c35 conectado (bucket público, objeto
  ausente -> 404). Falta una clave cloud real.
- Forense: **UNSAFE** (ver ANALYSIS.md).
- Conteos CAT 167 misma tanda: 225 apps / 355 formatos / 150
  supplied / 157 texto (Click Tunnel ya contaba; +sup:// y +xfsd://).
