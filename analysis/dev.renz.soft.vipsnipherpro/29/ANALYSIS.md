# VIP SNIPHER PRO 2.9 (29) — revalidación 2026-12-18

Paquete `dev.renz.soft.vipsnipherpro`, versionName 2.9, versionCode 29
(manifest binario). APKS `VIP_SNIPHER_PRO_2.9_18_471k.apks` SHA-256
`4e322b9ca1712f7cf91a25bf194b943157f4fedbb33b241bdaee499250cdb2af`,
base.apk SHA-256 `83b48bff2d4e14875058a6679b53178e32f6fe78d03cb8412a000eb9075dcece`.

Veredicto: REPETICIÓN del build 29 ya integrado en CAT 144
(`cdc34918`, 184 apps / 329 formatos / 108 supplied): tarjeta
`vip-snipher-pro`, decoder `decoders/Python/apps/VIP_Snipher_Pro/`,
`.vipsnipherpro` y `vipsnipherpro://` históricos RENZ. No es la
familia `civ.snipher.*` (SNY `civ.snipher.ssh`, Aura
`civ.snipher.v2ray`, método StrongTeam distinto). Sin tarjeta,
supplied ni formato nuevos; conteos sin cambio.

Método RENZ tres modos (ver README de la app): modo0 AES-128-CBC +
XXTEA delta 2052510689 −2; modo1 Threefish-256 tweak (0,0) +
AES-128-CBC; modo2 XXTEA + AES-256-CBC IV prefijado. Cambio de esta
ronda: escaneo genérico recursivo sobre todo candidato Base64
(modo conocido primero), nada se quita, sellados textuales con
`decryptionStatus`.

Asset `res/aa/d.js` SHA-256 `ef426464…99fb` byte-idéntico al
integrado; icono `res/i/cb.png` 512×512 SHA-256 `6a2ecaac…e6`
byte-idéntico.
