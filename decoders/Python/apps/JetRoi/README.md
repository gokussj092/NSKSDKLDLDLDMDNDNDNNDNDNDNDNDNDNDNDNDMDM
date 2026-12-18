# JetRoi (BC Net Lite) v1.11.27.1 — catálogo vivo y archivos `.bcnet`/`.bccnet`

Package `co.strongteam.jetroi`, versionCode 15, versionName v1.11.27.1,
app_name "BC Net Lite" (APKS de Play aportado por el propietario,
2026-12-18; base + arm64-v8a + es + xhdpi). Ya existía en el repo como
JetRoi build 13 / v1.9.28.1 (CAT 129: endpoint nuevo + claves rotadas
inferidas del núcleo de AT NET); este build confirma todo directamente
y cambia la extensión de archivo.

## Qué confirma/cambia build 15

- `libgojni.so` arm64 de este build: endpoint
  `https://strongteam.co/api/bcnetlitenew/` y cuerpo
  `hash=xsandokUpdatex` en `.rodata`; claves rotadas de 32 B en
  0x365646 (viva/export) y 0x365666 (asset/campos/archivos), valores
  solo en las constantes `KEY_*_NEW` de los decodificadores. Las
  claves pre-rotación K1/K2 ya no están en la librería; se conservan
  como respaldo para catálogos y `.bccnet` viejos.
- Manifest: importación `.bcnet` (`application/x-bcnet`,
  `application/octet-stream`, `.*\.bcnet`, ConfigFileParser). La
  extensión nueva es `.bcnet`; `.bccnet` (build 13) sigue soportada.
  Sin esquema URI propio: solo `v2rayng://install-config` /
  `install-sub` genérico.
- Icono nuevo BC Net Lite 512×512 (foreground xxxhdpi sobre fondo
  `#ffffff`), SHA-256
  `48281e920ceb526d4775fe65c22048b6064af575c777b0c8c2dec63f5895cfc2`.

## Método

Sobre: Base64 con una letra ASCII marcadora insertada en el índice 3
(catálogo vivo/exportación), `Base64(salt[16] || nonce[12] ||
AES-256-GCM(key, nonce, AAD=salt))`, `key = Argon2id(password, salt,
t=3, m=1024 KiB, p=1, 32 B)`. Asset sin marcador, clave de campos.
Sin HMAC separado: tag AEAD en exterior y en cada campo que abre; eso
no demuestra autenticación de conexión VPN. Transporte POST HTTPS
sin auth (`User-Agent: Go-http-client/1.1`).

## Evidencia 2026-12-18 (conteos, sin valores)

- Vivo: `POST /api/bcnetlitenew/` `hash=xsandokUpdatex` → HTTP 200,
  515,985 B (SHA-256 `3d96ddb85aa5e029…`). Abre con la clave viva
  rotada tras retirar el marcador: **Version 1.26, 15 servidores,
  500 redes**; 14 claves superiores, 24 por servidor, 23 por red,
  11,872 campos escalares, nada quitado. Sobres de campo: 130
  ubicaciones / 130 únicos, **130/130 abiertos, 0 sellados**
  (SlowDNSKey hex-64 en claro no es un sobre).
- Asset `assets/configfile.json` build 15 (496,832 B, SHA-256
  `b86bc7213135feff…`): abre con la clave de campos rotada, Version
  1.01, 13 servidores, 495 redes, 6/6 sobres de campo abiertos.
- `decode_fields()` escanea recursivamente todas las claves (sin
  whitelist, patrón Bee CAT 134) y conserva claves desconocidas;
  los sellados se cuentan con ubicación, nunca se quitan.
- Tests sintéticos `test_jetroi_bcnet.py` 6/6 OK: marcador rotado, respaldo
  pre-rotación, archivos `.bcnet` rotado / `.bccnet` viejo, JSON en
  claro, escaneo genérico con claves desconocidas, sellado contado.

## Pendiente honesto

Falta un `.bcnet` real exportado por la app en un teléfono
(verificación sintética con el método real + asset). Nada de esto
está desplegado: integración y despliegue los decide el coordinador
con autorización expresa.
