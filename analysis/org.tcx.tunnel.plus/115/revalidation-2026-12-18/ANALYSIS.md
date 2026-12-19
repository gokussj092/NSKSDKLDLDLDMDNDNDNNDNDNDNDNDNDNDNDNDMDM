# ANALYSIS — TCx Tunnel Plus 1.0.15 (115) revalidación 2026-12-18

Paquete `org.tcx.tunnel.plus`, versionName 1.0.15, versionCode 115
(manifest binario; minSdk 23, targetSdk 34). El `_19` del nombre del
APKS recibido no es el versionCode. **Repetición** del build ya
integrado como FILE_ONLY (`tcx-tunnel-plus`, `.tcx`,
`tcxtunnelplus://`): misma firma/semilla, intent-filter `.tcx` en
`TCxTunnelPlusMain`, strings `classes5.dex`/`a.rlb`/`custom_payload`
en classes3.dex, sin asset de catálogo (solo `v2ray_config.json`,
geoip/geosite, flags, `custom_routing_*`), sin intent-filter para el
esquema de texto, sin nube/share por código. La variante recibida es
arm64 (la histórica era armeabi-v7a); el método no cambia.

Método modo-0 RENZ: `Base64(XXTEA(AES-128-CBC(JSON)))`, semilla =
SHA-256 hex del certificado de firma, AES key `SHA-256(semilla)[:16]`,
IV cero, XXTEA delta `0x9E3779B9`. Mejora de esta revalidación:
escaneo genérico recursivo de campos en catálogo y perfil (antes solo
Servers/Networks/SSLNetworks/Username/Password y perfil verbatim),
validación estricta (longitud XXTEA + padding AES + UTF-8 imprimible;
hex-64/UUID parecidos excluidos), resultado solo datos y sellados en
`decryptionStatus`.

HMAC: sin MAC/HMAC observado en archivo/catálogo/transporte/conexión
(ver MANIFEST.json); integridad por padding + parseo JSON.
