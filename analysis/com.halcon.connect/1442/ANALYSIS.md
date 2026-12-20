# Halcon R Net 5.0.6/build1442 — análisis (CAT 159)

Estado: VERIFIED (catálogo vivo), sin desplegar.

## Observado

- Paquete `com.halcon.connect`, versionName 5.0.6, versionCode 1442,
  minSdk 24, targetSdk 36. `.apks` recibido 2026-12-19 con splits
  arm64/es/xhdpi. Certificado de firma distinto del de build1391.
- Tarjeta previa `halcon-r-net` (4.1.4/1391, catálogo 635/101) ya
  existía; esto es actualización, no app nueva, sin cambio de conteos.
- Actualizador Java (jadx): POST firmado al host que devuelve el
  nativo `getSecretHost`, con `hash`/`timestamp`/`integrity_*`/
  `app_version`/`vpn_active` en formulario y cabeceras `X-Auth-Hash`,
  `X-Timestamp`, `X-App-ID`, `X-HWID` (android_id),
  `X-Play-Integrity-Token`, `X-Integrity-*`, `X-App-Version`,
  `X-Vpn-Active`. Si el POST falla, GET de respaldo `getBackupHost`
  sin firma y timestamp 0. La respuesta se valida en nativo
  (`nativeExtractVersion`) antes de guardarse.
- Nativo `libnative-security.so`: 78 métodos RegisterNatives.
  Cadenas ofuscadas con stubs propios (semilla + xor incremental +
  rol8 3/5); recuperadas con `tools/native_string_extract.py`:
  host v2 prod/test del mismo panel, backup GitHub, secreto de firma
  rotado (64 prod / 66 test) y fragmento de contraseña rotado (64).
  Rama test/prod por comparación de huella de certificado.
- Firma: SHA256(timestamp decimal + secreto) hex, como en 1391.
- Sobre: mismo alfabeto de símbolos→Base64→nonce12/ciphertext/tag16,
  AES-256-GCM sin AAD, clave SHA256(password UTF8). Password nuevo:
  fragmento(64)+huella-certificado-mayúscula(64)+timestamp decimal.
  Por eso el broker empaqueta `{kind,timestamp,body}` (precedente Sibo).
- Archivo: sin intent de apertura de configs ni extensión propia;
  compartir/exportar es de registros (logs .txt). Texto: sin esquema
  de config; `halconconnect://mercadopago` es retorno de pago.
  Nube de configs: no existe. No hay muestra real que pedir.
- Icono xxxhdpi 192x192 byte-idéntico al de 1391 (mismo SHA256 PNG).
- PairIP/Play Integrity presentes en la app; el token viaja en la
  petición, pero el panel responde completo con el estado
  `pi_error` que la propia app envía sin token. No es solo local ni
  requiere catálogo por canal.

## HMAC (auditoría)

- Archivos: no aplica (sin formato de archivo).
- Catálogo: sin HMAC; autenticidad por tag AES-256-GCM del sobre y
  firma SHA256(timestamp+secreto) de la petición (no es HMAC).
- Transporte VPN / autenticación de conexión: no investigado; la
  presencia de primitivas en librerías no demuestra su uso ahí.

## Sintético / pendiente

- Tests con secretos sintéticos (64/128) y bundle; vector legado
  1391 conservado para sobres guardados.
- Pendiente: despliegue con valores env nuevos (ZIP privado del
  operador), prueba Node en VPS y en teléfono tras desplegar.
