# Conecta HTTP 5.0.0/code 543 — análisis CAT 152

- APK único `Conecta_HTTP_5.0.0_37_tito.apk` (37 MB, sha256 74323892…), sin splits;
  arm64-v8a + armeabi-v7a, 12 `.so` por ABI (liba7c1/libb8d2e VM nativa, libgojni,
  libdnstt, libtun2socks, libpdnsd, libmmkv, crashlytics, datastore).
- Paquete `app.conecta.pro`, minSdk 25, target/compile 37. Framework DTunnel
  (`com.dtunnel.*`), lógica en VM nativa; jadx parcial (OOM) suficiente para
  AppInitializer/DtApplication/MainActivity nativos.
- Remoto CAT 151 head `6868acad`: sin Conecta (ni árbol, supplied, formatos ni
  texto) → app NUEVA, no actualización ni repetición.
- Sin Play Integrity/AppCheck/PairIP (dex+manifiesto+assets). Pedro NO envía
  catálogo por canal.
- Archivo: sin extensión/intent registrable. Texto: `dt://`/`dtunnel://`
  deeplink + clipboard import (DtImportConfig, clave pública de importación);
  prefijos ya de Dark Tunnel, falta muestra real. Nube: sin referencia.
- Vivo exacto: gRPC TLS `grpc.dtunnel.com.br:443`
  `com.app.config.ConfigService/getConfigsV2`, `{user_id}`, metadata
  `client-version: 5.0.0`, UA grpc-java-okhttp. getVersion=8631,
  getCategories=6, getConfigsV2 27.717 B, 2ª descarga byte-idéntica.
  `data` AES-256-GCM (clave en respuesta) → 12 perfiles, 454 hojas, 442 tras
  quitar `url_check_user`, 0 sellados, sin APIs de descarga ni IDs anuncios.
- Secreto: `user_id` solo env `SPDECODE_CONECTA_HTTP_REQUEST_ID`, ZIP privado.
- Icono 512×512 `res/drawable-nodpi/ic_launcher.png`.
