# SuperFlash VPN 187.0.1

Paquete `speicers.diablo.vpn`, build 187 (actualizacion de 184.0.1, misma
tarjeta `superflash-vpn`, sin cambio de conteos). Catalogos SV5C v2 release
157 completos: firma Ed25519, registros XChaCha20-Poly1305 autenticados
todos antes de devolver exito, campos AESED AES-256-CBC + rotacion Java 21.
Sin Play Integrity/sesion/Keystore para descargar ni descifrar offline.

Fuentes fijas (187 rota servidores; usuarios del host nuevo aun 404
"todavia no hay un catalogo publicado", se conserva la fuente anterior cuyo
unico registro es identico al empaquetado 187):

- Servidores: `https://gen.spei.click/updates/superflash/servr_superflash_sv5c`
- Usuarios: `https://raw.githubusercontent.com/apksdemons/apks2/refs/heads/main/supervpn/user_superflash_sv5c`

Descarga como la app: GET plano, `Accept: application/octet-stream`, UA
Dalvik (HttpURLConnection sin UA propio), sin auth ni redirecciones.
Validado en vivo 2026-12-20: servidores Version 3, 267 registros, 3750
campos hoja (3040 no vacios), 0 sellados; usuarios Version 5, 1 registro,
8 hojas, 0 sellados. Assets empaquetados 187 tambien completos
(servidores Version 1/267, usuarios Version 1/1).

Sin ruta de archivo registrable (importacion interna sin sufijo/intent,
falta muestra real), sin texto y sin nube. Icono original identico al de
184 (192x192, mismo SHA-256), sin cambios. Ver TESTING.md y manifest.json.
Expediente: `analysis/speicers.diablo.vpn/187/`.
