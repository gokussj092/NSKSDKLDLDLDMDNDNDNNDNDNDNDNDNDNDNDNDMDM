# Halcon R Net 5.0.6/build1442 — resultados

- Catálogo vivo completo (2026-12-19): dos POST v2 firmados,
  HTTP200/2.316.792 bytes cada uno, sobres distintos por timestamp,
  mismo documento descifrado: **Version 928, 324 servidores,
  4.870 campos hoja, 0 sellados** (237 FREE / 87 VIP). Todos los
  campos se conservan, incluidos desconocidos (`isUdpTunnel`,
  `protocolBadge`, etc. en un registro).
- Reusar un timestamp firmado: `{"error":"Request Expired or
  Replayed"}` — el POST firmado no se reintenta.
- Backup GitHub: HTTP404 (14 bytes), como en 1391.
- Archivo/texto/nube: no existen rutas de config en 5.0.6; nada que
  registrar ni muestra real que pedir.
- Secretos rotados: van solo en ZIP privado del operador para el
  env del servidor al desplegar; nunca en git/chat.
- Estado: CONNECTED actualizado en CAT 159, sin desplegar.
  No repetir hasta build > 1442.
