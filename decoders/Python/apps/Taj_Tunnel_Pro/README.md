# Taj Tunnel Pro TAJ-Build36 — staging (sin push, sin deploy, sin CAT bump)

Paquete `com.tajtunnel.pro`, versionCode 36, versionName TAJ-Build36
(minSdk 24, targetSdk 36). **App NUEVA**: en CAT 148
(191 apps / 336 formatos / 115 supplied / 126 texto) no habia tarjeta,
supplied, icono, decoder ni ruta `.taj`. Familia rased.vpn (mismo
`gremlin.json`, mismo Base64 -> XXTEA modificado que RJC/Mx PRO) con
endpoint propio en gismoplay.

- Catalogo vivo: GET `gismoplay.com/updater/1906266efd28bb1a6301e8df7d4471`,
  200 completo con UA normal (403 solo al UA por defecto de
  python-urllib), sin cabeceras de integridad/auth, Version 571,
  41 Free_servers, 0 Premium/Vip/Private, 1453 Payloads,
  16356/16356 campos hoja, 0 sellados. Asset `gremlin.json`
  Version 523, 34/1419, 15919 campos. Sin LIAPP en este build;
  Pedro no tiene que enviar el catalogo por el canal.
- Archivo `.taj`: manifiesto `ImportTweakActivity` `.*\.taj`,
  exporta a `Downloads/TAJTUNNELPRO/`; hex -> XOR clave compartida
  12 B (presente en `libputils.so` de este APK, offset 0xc549b) ->
  JSON. Sintetico verificado; **falta muestra `.taj` real exportada**.
- Texto: la cadena `taj://` existe pero se carga y descarta en el
  constructor (sin esquema ni import por pegado): no se registra.
  Nube: sin ruta cloud que conectar.
- Icono: `res/drawable/ic_app_icon.png` 512x512, SHA-256
  `1a8cef428bc653e9206b19d6be0bcab628166fbfccdb050e5edccc695c028eae`.
