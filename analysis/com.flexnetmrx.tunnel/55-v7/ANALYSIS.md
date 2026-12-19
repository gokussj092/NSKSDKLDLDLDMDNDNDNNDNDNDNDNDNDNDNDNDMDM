# FlexNet FLXCFG v7 — análisis (2026-12-19)

## APK recibido
`Flex_Net_V_2.4_3_i58h.apk`: `com.flexnet.tunnel`, V 2.4, versionCode 46,
minSdk 24, targetSdk 36, SHA-256
`bb30b8aa5bb4207c97f19f752eeefb2fb87b417b6e491864c8508cce4c6ae5cb`.
Es byte-idéntico al APK B46 ya analizado: contiene la época offline v6
(`flexnet.offline.epoch.`) y NO contiene la época ordinary de v7
(`flexnet.ordinary.epoch.` ausente). Por tanto este APK no exporta ni abre
v7; la ruta v7 se verificó en el DEX de la build 55 ya presente en el
workspace (`com.flexnetmrx.tunnel`, clases `config.e`/`config.g`).

## Muestra v7 real
`T.g_pkg_20br__2__0_3z2t.flex`: 1361 bytes, SHA-256
`3f647fcf929fc8e9425547a006cd23ce475254305624ed4f315fc830fc6a7525`.
Cabecera: FLXCFG, versión 7, modo 1, suite 1, build mínimo 53, época
`acb3235980f0ea408b297f9657b340be`, nonce 12 B, payload 1316 B
(45 + 1316 = 1361 exacto). Interior esperado: 1300 bytes.

## Formato v7 (DEX build 55)
- `config.g.c`: valida v6 o v7 con la misma cabecera de 45 bytes, build
  mínimo 44..55 y longitud exacta; devuelve el id de época (bytes 13..29).
- `config.g.i`: sella v7 — misma cabecera que v6 con byte de versión 7,
  AES-256-GCM, nonce 12 B, AAD = cabecera de 45 bytes.
- `config.e.z`: al importar, v7 abre con la clave Keystore
  `flexnet.ordinary.epoch.<id>` (v6 usa `flexnet.offline.epoch.<id>` con
  respaldo hardware); el interior es el mismo contenedor v5 offline.
- `config.e.K`: exporta v7 con la época ordinary activa (`ordinaryActive`).
- Aprovisionamiento ordinary: registro firmado EC P-256
  (`flexnet.ordinary.sign.v1`) + RSA-2048 OAEP (`flexnet.ordinary.wrap.v1`);
  el servidor envía épocas envueltas (80 B: clave 32 + id 16 + binding 32)
  que se importan a Keystore no exportables (`getEncoded()==null`).
  No hay derivación offline: el id de época es público y no calcula la clave.

## Resultado
Soporte v7 en el codec: inspección completa, `OFFLINE_KEY_REQUIRED` honesto
sin clave (antes `UNSUPPORTED_VERSION`), apertura completa v7+v5 interior
con la clave de época autorizada de 32 bytes. La muestra real sigue sellada:
su clave ordinary vive en el Keystore del dispositivo que la exportó.
