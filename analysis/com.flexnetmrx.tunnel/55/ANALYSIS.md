# FlexNet V 2.5 / build 55

Paquete `com.flexnetmrx.tunnel` (antes `com.flexnet.tunnel`), minSdk 24, targetSdk 36, pairip. APKS SHA-256 `33970afa0307d399250992952ece128a5598bbf44b65aedb84ddb663e257766d`; base.apk `159e468de03be40378986a05b5b2187b40f55d33efe79fc3d1b979c2f7e9b395`. `libvpnbridge.so` arm64 byte-identico al de B46 (`a1779083...`), sin rotacion de raiz/materiales.

## Rutas

- Archivo `.flex`/`.flexnet`: ya registrado (329 formatos, sin cambio); FLXCFG v5/v6 y campos protegidos FLXFLD sin cambio de formato; `CLIENT_BUILD` 46->55. Falta muestra real exportada por V 2.5; v5 online sigue requiriendo clave autorizada y v6 clave de setup Keystore.
- Texto `flex://`/`flexnet://`: ya registrado (120 textos, sin cambio); falta enlace real de V 2.5.
- Nube: import/export existe en la app (`flexnet_cloud_v2`, EP_CLOUD_IMPORT/EXPORT), no conectada; falta ID/enlace real.
- Catalogo incluido FBS1: completo, ver RESULTS.md.
- Catalogo vivo protegido: solo local (enrollment + hardware attestation + RSA de la peticion autorizada, TLS fijado a `95.111.235.56:9443`, endpoints `/api/flexnet/servers`, `/api/v5/ordinary/version?catalog=tls`, ssh/ordinary catalog). Sin Play Integrity en el APK. No hay tarjeta supplied de servidor; segun regla del operador ese catalogo se envia por el canal.
