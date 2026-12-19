# RA Tunnel Lite 1.4/code 14 — analisis

Estado: VERIFIED (catalogo vivo completo). Actualizacion de la tarjeta
supplied existente `ra-tunnel` (1.3/code 13 en CAT 151), no app nueva.

- Identidad: `org.ratunnellite.xyz`, 1.4/code 14 (el 36 del nombre del
  APKS es compileSdk). Splits base/arm64/es/xhdpi; 10 .so en arm64,
  cifrado RENZ en `libovpn3.so` (RenzUtils decrypt/encrypt nativos;
  read/writeServer/Payload existen en el .so sin declarar ni usar).
- URL del catalogo ofuscada en dex (`hl.a(long)`); desofuscada y
  verificada: GET Volley sin cabeceras a GitHub raw `update.js`.
  La URL de 1.3 ya no responde.
- Cifrado sin cambios: Base64(AES-128-CBC(XXTEA(JSON))) y campos igual.
- Archivo `.js`/`.rj`: importacion de actualizacion de catalogo, mismo
  sobre; sintetico verificado, sufijo generico no registrable, falta
  muestra real. Texto: sin esquema propio. Nube: no existe.
- Play Integrity: PairIP solo licencia local; el GET publico abre
  completo desde servidor, Pedro no envia catalogo por el canal.
