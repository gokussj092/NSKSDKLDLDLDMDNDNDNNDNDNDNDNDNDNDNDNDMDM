# Conecta HTTP 5.0.0/code 543 (`app.conecta.pro`)

App NUEVA en CAT 152 (no existe en el remoto CAT 151 `6868acad`), white-label
del framework DTunnel, distinta de las tarjetas `dtunnel-vpn` y `dtunnel-mod`.

| Ruta | Estado |
|---|---|
| Archivo | sin extensión ni intent-filter de archivo registrable |
| Texto | deeplink `dt://`/`dtunnel://` + importación por portapapeles en la app; prefijos ya registrados a Dark Tunnel, carga sin verificar, falta muestra real de importación |
| Nube | sin referencia/ID cloud que conectar |
| Catálogo vivo | **completo, verificado en vivo 2026-12-18 (2 descargas byte-idénticas)** |

Catálogo: gRPC TLS `grpc.dtunnel.com.br:443`,
`com.app.config.ConfigService/getConfigsV2`, request `{user_id}`, metadata
`client-version: 5.0.0`; `data` es sobre AES-256-GCM con clave en la respuesta
(mismo método que DTunnel VPN). Versión 8631, 12 perfiles en 6 categorías
(SSH_PROXY ×10, SSH_BHTTP ×2), 454 hojas, 442 tras quitar `url_check_user`
(API checkuser), 0 sellados, sin IDs de anuncios. El `user_id` va solo en el
env del servidor `SPDECODE_CONECTA_HTTP_REQUEST_ID` (ZIP privado para Pedro,
nunca en git/chat/resultado).

Sin Play Integrity/AppCheck/PairIP: Pedro no envía el catálogo por el canal.
APK único (sin splits; arm64-v8a + armeabi-v7a, 12 `.so` por ABI; lógica en VM
nativa `liba7c1.so`/`libb8d2e.so`). Icono 512×512 del APK.
