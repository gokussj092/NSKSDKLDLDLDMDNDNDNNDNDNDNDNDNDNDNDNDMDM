# Lets VPN Go 1.7 (17) — revalidación 2026-12-18

El APKS recibido (`Lets_VPN_Go_1.7_3_3afp.apks`, SHA-256
`00f52b12b0887c802b1436307dacfc062de3da8f706dc02fbbd40ca6ee1641ae`)
es la misma build ya integrada: paquete `smith.vpn.ko.ni.pro`,
versionName 1.7, versionCode 17 (manifest binario; el `_3` del
nombre no es el versionCode), minSdk 23, targetSdk 36.
**Repetición revalidada**, no app nueva ni actualización: tarjeta
`lets-vpn-go` CONNECTED, supplied (108), `.letsvpngo` (329
formatos), `letsvpngo://`, icono y expediente ya existían en
CAT 145 `f3f869d6` (184 apps / 329 formatos / 108 supplied).
Sin cambio de conteos. No repetir hasta build realmente más nueva.

Evidencia en el binario recibido: base.apk SHA-256
`e3376675f9fd20e095fac0fed8e4b4c61bb2820b719c3f0cfff9d49f7304cae1`,
split arm64 `c80202294df6dd4ad7f1d914316dfeeab7d9e17df4d1458656214dd35e618f64`.
Material RENZ sin rotación en `libovpn3.so` arm64: FIXED_SALT
`0x20a568`, KEY_SEED `0x20a588`, IV `0x20a5a8` (cada uno 2
ocurrencias). Icono `res/i/c9.png` byte-idéntico al integrado
(SHA-256 `0873e445...ac52f`). Actividades
`renz.javacodez.vpn.activities.LetsVPNGoMain`; sin intent-filter de
esquema/extensión en el manifest (importación por pegado/selector).
Sin ruta cloud de configs que conectar (Firebase/ads no son ruta
de configs; Telegram es solo enlace al canal).

Método sin cambio (sobre modo 0 sin paso `-2`, modo 1 Threefish
tweak `index*192`, modo 2 portador invisible), con refresco del
decoder: escaneo genérico recursivo por forma de sobre (sin
whitelist de nombres; `FIELD_MODE` queda como documentación),
sellado codificado + `decryptionStatus`, resultado solo-datos sin
quitar campos. `.letsvpngo` pasa a override C8 con fallback C0 y
parcial honesto en engine (archivo y catálogo supplied).

Catálogo: GET público sin auth ni Play Integrity; **no hace falta
que el operador envíe el catálogo descargado/local** ni archivo alguno
para el catálogo. Solo falta, opcional, una muestra real `.js`/`.rj`
exportada o un enlace `letsvpngo://` real para cerrar extremo a
extremo (sintéticos verificados).

HMAC: no se observó HMAC separado; integridad por padding
PKCS#7/XXTEA de cada sobre. Transporte: HTTPS GET fijo sin auth
ni cookies, UA Dalvik en el registro supplied. Autenticación de
conexión VPN: no investigada en esta revalidación (método
existente).
