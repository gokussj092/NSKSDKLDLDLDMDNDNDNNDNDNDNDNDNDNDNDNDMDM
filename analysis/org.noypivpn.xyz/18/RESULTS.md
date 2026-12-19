# NOYPI VPN 1.8 — resultados

- Catálogo vivo completo (2026-12-18, dos GET idénticos con el token
  embebido en la app): Version = correo del operador (cadena no
  numérica), 1 Server, 1 Network, escaneo genérico recursivo
  18/18 campos abiertos (modo 0: 10, modo 1: 4, modo 2: 4), 0
  sellados. JSON de resultado solo datos
  (Version/Servers/Networks/Username/Password/Notes); nada se quita.
- Anónimo sin token: HTTP 404. En servidor, la tarjeta CONNECTED
  requiere la env de operador `SPDECODE_NOYPI_GITHUB_TOKEN`; sin
  ella, `REMOTE_NOT_CONFIGURED` (patrón Cloud Custom).
- Archivo/texto: verificado sintético (round-trip `noypivpn://`,
  cifrado directo, JSON en claro, campos modo 1/2 + portador,
  sellado reportado) y el cuerpo vivo abierto como `.js` coincide
  con el catálogo. Falta muestra real `.js`/`.rj` exportada y
  enlace `noypivpn://` real.
- Nube: no existe ruta cloud de configs que conectar.
- Play Integrity: no aplica/no observado (PairIP licencia). Solo
  local: no aplica. Pedro no necesita enviar el catálogo.
- Estado staging: CONNECTED pendiente de env al desplegar; sin push,
  sin deploy, sin bump de CATALOG_VERSION (coordinador).
