# 24clan VPN Lite 7.5/71 — revalidación CAT 164 (2026-12-20)

Repetición exacta de la build ya integrada (`net.tcodes.vpn`,
versionName 7.5, versionCode 71; splits base/arm64-v8a/es/xhdpi;
icono 512×512 byte-idéntico al registrado). Sin tarjeta nueva ni
cambio de conteos (212/348/135/151, CATALOG_VERSION 164).

## Rutas

- Archivo `.green`: SÍ. Manifest VIEW file/content */* *.green;
  importación en Splash/Main/Servers/Tweaks con la constante de
  formato de la familia (XXTEA modificado). Sufijo ya registrado
  como Green; en CAT 164 Lite se conecta también por supplied
  (`extensions:["green"]`, bridge `decode_profile`). Sintético
  verificado; falta muestra `.green` real de Lite.
- Texto: NO hay scheme propio (file/content, https Play, Firebase
  genericidp/recaptcha). Nada registrado, ningún prefijo `::`.
- Cloud: NO hay ruta por código/referencia. Nada conectado.
- Vivo: GET exacto de la app (sin cabeceras propias, UA
  Apache-HttpClient) HTTP 200 con 2 bytes `AA`: archivo vaciado en
  el servidor, revalidado 2026-12-20. No es autenticación ni Play
  Integrity/AppCheck (solo PairIP de licencia); Pedro no envía
  catálogo por canal. La segunda ruta updater del APK es el feed de
  anuncios (HTTP 200, 4 bytes), no un catálogo.
- Incluido `assets/defconf` v1.2 descifrado completo: 14 servidores,
  1505 tweaks, 19298 campos hoja, 0 sellados (certificados Base64 =
  configs OpenVPN en claro; payloads en claro; sin JSON anidado).
- Tarjeta marcada parcial honesto (`PARTIAL_CATALOG_IDS`) mientras
  el vivo siga vacío; el decoder abrirá el vivo sin cambios si el
  vendor lo republica.

No repetir hasta build >71.
