# SpeiGo VPN 1.3.54/build165 — actualización de fuente

## Identidad
- Paquete `netfree.mx.speigovpn`, nombre SpeiGo VPN, versionName 1.3.54,
  versionCode 165 (base.apk del .apks; splits arm64-v8a/es/xhdpi).
- .apks SHA-256 `8e6ea8ea81bb74b1cd7e538d55c126e0a13010cf0bba2617ee71e1bc8f913a08`;
  base.apk `aad2d2b120f3371359707ba98cefab171b56f15fa53a010c02e83fd713025006`.
- Firmante SHA-256 `610389f5895406cde161eae4ed3cb245512e58aa064f2a4ae6ba06acfb7aa386`,
  idéntico al de build159. Icono xxxhdpi 21564 bytes, SHA-256
  `09acd58c6af0d0892530574cd33e3d417ed1743bea741337de33f56b87dc6581`, idéntico.
- Ya existía: tarjetas `speigo-vpn-configs` y `speigo-vpn-ssh` desde
  1.3.48/build159. Esto es ACTUALIZACIÓN, no app nueva ni repetida.
  Sin entrada en supplied-integrations, file-formats ni text-formats.

## Qué cambió
- El descargador (HttpURLConnection, solo `Accept: application/octet-stream`,
  sin cuenta/token/sesión/Play Integrity) construye las URL desde arreglos de
  enteros con XOR `(i*29+seed)&255`. Resultado:
  - propósito 1: `https://gen.spei.click/updates/speigo/servr_speigosx_sv5c`
  - propósito 2: `https://gen.spei.click/updates/speigo/user_speigo_sv5c`
- `Configs` (clase del vault) mantiene SV5C v2, SECURITY_RELEASE_CODE 112,
  firma Ed25519 `SV5C-SIG-V2`, registros XChaCha20-Poly1305 y campos
  AES-256-CBC/rotación ya integrados en build159. El material no cambió:
  los assets incluidos y el vivo nuevo abren completos con el decoder actual.
- Archivos de update locales renombrados a `r5b2_web1_servers.sv5c` /
  `r5b2_web1_users.sv5c` (+ metadata), con fallback a
  `assets/vault_updates/{servers,users}.sv5c`.

## Vivo verificado (2026-12-20)
- Configs nuevo: HTTP 200, 411783 bytes, SHA-256
  `7ffecc3805d824378f5394aeb6d7450bb8f4433477fcfdd674307f59b3c9d27a`,
  Version 3, 267 registros, 3750 campos hoja, 42 claves distintas,
  0 registros sellados (11 cadenas largas tipo payload en claro).
  Cloudflare responde 403 al UA por defecto de Python; con UA
  `SP-DECODE/1.0` (el del broker) responde 200 igual que con Dalvik.
- Configs heredado (GitHub): HTTP 200 pero degradado a 1733 bytes,
  Version 33, 1 registro, 16 campos hoja. Ya no se usa.
- Usuarios nuevo: HTTP 404 `{"error":"Todavía no hay un catálogo publicado."}`.
  La app cae al asset incluido (Version 1, 1 registro, 8 campos hoja).
- Usuarios heredado (GitHub): HTTP 200, 1233 bytes, Version 3, 1 registro,
  8 campos hoja, abre completo. Se conserva para la tarjeta SSH hasta que
  el endpoint nuevo publique; entonces migrar y re-verificar.
- Assets incluidos: servers Version 1 / 267 registros / 3750 campos hoja;
  users Version 1 / 1 registro / 8 campos hoja. Ambos abren completos.
- Campos nuevos en claro frente a build159: `bhttp_upload_slots`,
  `bhttp_download_slots`, `hcr_tls`, `hcr_allow_insecure`,
  `ssh_userpass_enabled`, `v2_idpath_enabled`, `xhttp_http_host`,
  `xhttp_proxy_hosts`, `xhttp_proxy_port`, `xhttp_tls_sni`. Se conservan
  tal cual; el JSON de resultado es solo datos descifrados.

## Archivo / texto
- Sin formato de archivo ni texto certificado. El importador interno
  (picker) lee el archivo elegido como líneas de texto y escribe
  `r5b2_web1_servers.sv5c`; sin muestra real exportada no se registra
  sufijo `.sv5c` ni prefijo de texto. Muestra faltante: archivo real
  exportado/importable de SpeiGo si Pedro lo consigue.

## Auditoría HMAC / integridad
- Archivos/catálogo: firma Ed25519 sobre SHA-256 con dominio `SV5C-SIG-V2`
  verificada en cada documento; cada registro AEAD XChaCha20-Poly1305 con
  AAD ligada a cabecera/hash de metadatos/propósito/release112; claves por
  HMAC-SHA256 (KDF SVR5B2). Sin HMAC de archivo separado.
- Transporte: HTTPS con TLS verificado, sin redirecciones en el broker,
  DNS/IP pública vetada como el resto de proveedores. Sin autenticación de
  sesión para descargar el catálogo.
- Conexión VPN: no evaluada en esta actualización; la mera presencia de
  HMAC/KDF en el catálogo no demuestra autenticación de conexión.

## Límites
- SSH sigue en la fuente heredada por el 404 del endpoint nuevo (parcial
  honesto, documentado). No se falsea catálogo de usuarios nuevo.
- No se ejecutó código del APK ni se eludió integridad/atestación; la
  descarga replica la petición pública de la app.
- Conteos del catálogo SP-DECODE sin cambio (actualización en sitio).
