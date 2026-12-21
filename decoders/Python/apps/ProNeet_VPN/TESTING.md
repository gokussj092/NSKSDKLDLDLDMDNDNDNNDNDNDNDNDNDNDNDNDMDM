# Comprobación puntual — ProNeet VPN 27.11 (96), CAT 164 misma tanda

Fecha: **2026-12-20**. Base remota `6674a67caf6e5656d38b54775149b886c092d0c2`
(conteos 212 apps / 348 formatos / 135 supplied / 151 texto, sin cambio).
Identidad: **actualización** de la tarjeta existente `proneet-vpn`
(`com.proneet.vpn` 27.11, build 88 → 96), no app nueva ni repetición exacta:
mismo paquete, claves, 23 campos e icono (WebP xxxhdpi SHA-256
`8681e5d5…` idéntico), assets incluidos refrescados.

Splits `.apks` (SHA-256 `25c2d622…`): base `39156b0e…`,
`split_config.arm64_v8a` (libconscrypt_jni, libdns, libpdnsd, libtun2socks,
libtun2socks2), `split_config.es`, `split_config.xhdpi`. Sin librería
nativa de catálogo que falte.

| Fuente | Bytes | Versión | Servidores | Hojas | Procesados / no vacíos | Sellados |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Incluido `assets/config/config.json` (usuario) | 38037 | 1.0.0 | 25 | 1127 | 575 / 266 | 0 |
| Incluido `assets/config/config.mvgl` (token) | 38329 | 1.0.0 | 23 | 1037 | 529 / 306 | 0 |
| **Vivo MODO USUARIO** | **39302** | **1.0.1** | **26** | **1172** | **598 / 273** | **0** |
| Vivo MODO TOKEN | 1 (`0A`) | — | — | — | — | fuente en blanco |

SHA-256 vivo usuario: `eac78b216f5fb15d33ab317baa619fe3fc35cb00a57f90844325a4832b3aadbb`.
Descarga exacta de la app: `ConfigUpdate.doInBackground` pide **ambas** URLs
con GET plano `HttpURLConnection`, sin UA/cabeceras/auth propias, sin
redirecciones en el broker. Sin Play Integrity/AppCheck en la ruta; Pedro
no envía catálogo por el canal.

Resultado: tarjeta `remote:"proneet-vpn"` habilitada **parcial honesto**
(`PARTIAL_CATALOG_IDS` + `decryptionStatus.missingSources:["token"]`,
`unresolvedFields:0`); si token publica, el sobre dual pasa a completo.
Rutas: archivo no existe registrable (assets internos, sin muestra
exportada), texto sin esquema propio (manifiesto sin scheme/host), nube de
configuraciones no existe. Conteos CAT 164 sin cambio: 212/348/135/151,
`CATALOG_VERSION` se mantiene 164. Sin tokens/env nuevos. NO desplegado.
