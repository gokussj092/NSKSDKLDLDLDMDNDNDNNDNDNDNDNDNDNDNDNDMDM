# HTTP FenixVPN 21.7/code 203 — análisis

Actualización de tarjeta existente `http-fenixvpn` (19.4/181), no app
nueva ni repetición. APKS de Play `HTTP_FenixVPN_21.7_0_bv9j.apks`
(70.844.606 B, SHA-256 `8972f18b…`), base.apk SHA-256 `7a96a048…`,
minSdk 32, targetSdk 36.

## Protección

Código protegido con KovSec: dex stub (~55 KB en total) +
`assets/protection/kov-sec.dat` (14.325.640 B). No se extrajo ninguna
URL ni clave del binario protegido. Sin Play Integrity en el
manifiesto; el catálogo vivo responde 200 completo sin cabeceras de
integridad/firma/auth (dos veces, cuerpo idéntico): no está gateado ni
es solo-local, y no hace falta enviar el catálogo por el canal.

## Catálogo: fuente rotada, método intacto

La fuente de servidores de 19.4 ahora sirve un aviso de actualización
(Version 1598, 408 B, 1 registro con campos en texto plano
«ACTUALIZA NUESTRA APP»); los repos intermedios del proveedor sirven
el mismo aviso. La fuente rotada se identificó por el patrón público
de repos del proveedor (repo más reciente, creado 2026-12-13, push el
día de la comprobación) y se verificó por descarga y descifrado:
Version 1596, 303 servidores, 2.150/2.150 campos abiertos, 0 sellados,
394.176 B, SHA-256 `f6c034ea…`, dos GET byte-idénticos.

El método no rotó: asset incluido `assets/flags/config.png` (Version
1, 1 servidor, 10/10) y catálogo vivo abren con las recetas WakkoDev
de 19.4 (MD5 encadenado + AES-256-CBC; campos URL-safe Base64 IV16 +
AES-CBC + rotación UTF-16). Usuarios sin rotar: fuente anterior viva
Version 38, 1 perfil, 6/6; asset `usr.png` idéntico a 19.4. Icono
byte-idéntico a 19.4 (`bff1df78…`).

Apertura de campos convertida a escaneo genérico recursivo sin
whitelist: todo valor con forma de sobre se intenta, claves planas
conocidas excluidas, campo conocido sellado conservado y reportado en
`decryptionStatus` (el aviso anterior queda parcial honesto con 3
sellados en vez de tumbar el lector).

## Archivo / texto / nube

- Archivo `.sks`: `ConfigImportFileActivity` (exportada,
  VIEW/BROWSABLE, sin esquema/mimeType) y `ConfigExportFileActivity`
  presentes. Recetas GCM/DES de 19.4 sin cambio, sintético verificado;
  falta muestra `.sks` real exportada.
- Texto: sin esquema propio en el manifiesto; nada que registrar.
- Nube: sin ruta cloud de configuraciones que conectar.

## HMAC

Sin evidencia de HMAC en archivos/catálogos (GCM aporta tag en `.sks`
actual; CBC/DES sin MAC), transporte (HTTPS del proveedor) ni
autenticación de conexión VPN en lo observable sin el código
protegido. No se capturó ni registró ningún secreto de autenticación.

## Límites

La identificación de la fuente rotada es por patrón público +
verificación completa de descarga/descifrado, no por extracción del
binario protegido. Si en el teléfono la app muestra otra Version de
catálogo, hay que revalidar la fuente.
