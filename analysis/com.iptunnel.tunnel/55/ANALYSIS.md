# IP Tunnel 1.5.5-alpha / code 55 — análisis

Estado: PARTIAL (Play Integrity/sesión). Actualización de tarjeta
existente `ip-tunnel` (49 CONNECTED), no app nueva, no repetición.
APKS base+arm64+xhdpi; .so solo en split arm64 (16, ver README del
decoder). Strings R8 `tu3` descifradas (Random(seed) XOR nextLong):
URL/clave XXTEA/catálogo incluido sin cambios; entrega v2 nueva con
sesión app_attest Play Integrity, prueba ECDSA P-256 de dispositivo y
sobre RSA-OAEP+AES-256-GCM firmado RS256. Archivo sin sufijo, clave y
firma sin cambios, sintético verificado, falta muestra real. Sin texto
propio. Nube publish/fetch existe, no conectada, falta clave real.
