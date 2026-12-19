# AR PRO VPN 3.0 / code 3 — analisis (staging, NO push, NO deploy)

- Fuente: `AR_PRO_VPN_3.0_1_hgzt.apks` (51015465 B, sha256
  `bc9441aa17f2ff30360028f5f971addeb7307b674222e1ac661e1b35f96250b2`),
  splits base (`1ee84b3d...`), arm64_v8a (`86fa0f8f...`), es, xhdpi.
- Manifiesto (AXML propio): paquete `noob.arpro.vpn`, versionName 3.0,
  versionCode 3, minSdk 24, targetSdk 36. ImportActivity VIEW
  `.*\.ar`; sin esquema de texto propio en manifiesto/strings
  (solo estandar http/https/file/wg). PairIP licencia presente;
  Firebase AppCheck solo como registrar, sin uso en la ruta de
  catalogo conocida (GET plano historico, sin atestacion).
- Es ACTUALIZACION de la registrada 2.0/code 2 (supplied `ar-pro-vpn`
  CONNECTED, formato `ar`, tarjeta existente): conteos sin cambio
  200 apps / 344 formatos / 125 supplied / 147 texto sobre CAT 157
  (`0d63c09c`). Icono xxxhdpi 192x192 identico en pixeles al vigente.
- Recurso incluido `res/raw/noobdev.js` (2748 B, sha256
  `6e3e10f6...`): abre COMPLETO con `arpro.py` vigente (XTS modo 5 +
  GCM modo 0 + CBC modo 1): 1 servidor, 1 tweak, 73 campos hoja
  (23+25+25), 13 GCM + 2 CBC descifrados, 58 planos, 0 sellados,
  0 NOOB_ pendientes. El contador heuristico marca 1 (URL en claro).
- Archivo `.ar`: registrado y sintetico completo (28 campos,
  round-trip OK, self-test 9/9). Muestra real exportada 3.0: FALTA.
- Texto: no propio. Nube/cuenta: no. Catalogo vivo: PARCIAL HONESTO
  (ver RESULTS.md). HMAC: ninguno observado en archivo/catalogo;
  transporte HTTPS historico; autenticacion de conexion VPN no
  auditada aqui (no se afirma).
