# Speicers Pro VPN 104.1.29/code132 — CAT 161 (staging)

Actualización de la tarjeta existente `speicers-pro-vpn`
(netfree.mx.store, misma firma e icono que 120/123). El feed SPCF1
firmado que en build123 respondía 404 «sin publicación» ya publica:
manifiesto + archivo descargados y abiertos completos dos veces
(Version 8, 73 servidores, 1,272 campos hoja, 1,000 campos cifrados,
0 sellados; sin cuenta/sesión/Play Integrity en esta ruta).
Incluido Version 4/69/1,063/807/0; secundario glifos 9/32/418.
Tres claves de campo nuevas en registros combo abren a vacío con el
cifrado conocido. Broker de staging: dos GET fijos con verificación
RSA del manifiesto en JS y re-verificación completa en el worker
(bundle manifiesto+archivo, Version/count). La fuente GitHub
histórica build120 (35/74) deja de ser la servida.

Archivo `.sks` sin cambios (ruta genérica registrada; falta muestra
real). Sin texto propietario. Cloud nuevo por enlace
`speicerspro://import?url=` → `https://<origen>/i/<token32>[#clave43]`:
un solo uso, ligado al dispositivo, contraseña y Play Integrity
opcionales; no conectado ni canjeado sin enlace real.
Detalle en decoders/Python/apps/Speicers_Pro_VPN/ANALYSIS.md.
