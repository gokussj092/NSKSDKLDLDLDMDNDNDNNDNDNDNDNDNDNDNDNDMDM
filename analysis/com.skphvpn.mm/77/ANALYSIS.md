# ANALYSIS — PPH GOOD VPN 1.7.4 (com.skphvpn.mm, versionCode 77)

Fecha: 2026-12-18. Base: CAT 150 (194 apps / 340 formatos / 118 supplied /
129 texto). Staging sin push ni deploy. Actualización de la tarjeta
existente `pph-good-vpn` (1.7.2/75), no app nueva: sin cambio de conteos.
Sale de pendientes de APK de Play. No repetir hasta build > 77.

## Identidad y splits

APKS de Play `PPH_GOOD_VPN_1.7.4_8_he4k.apks` (40.308.547 B,
SHA-256 `154ceb8c…`): `base.apk` (23.391.750 B, `1e0e3c57…`),
`split_config.arm64_v8a.apk` (24.269.782 B, `4759957a…`, libs
gojni/h1/h2/h3/ovpncli/mmkv/dns/pdnsd/tun2socks) y
`split_config.xhdpi.apk` (71.268 B, `e65e9866…`, solo drawables).
Manifiesto: 1.7.4/77, minSdk 24, targetSdk 36, sin intent-filter de
archivo y sin esquema propio (solo `https` genérico browsable).
Icono `res/drawable/ic_app_icon.png` 512×512 byte-idéntico al ya
publicado (`ac8ac7a1…`).

## Play Integrity / solo local — AVISO

**PairIP presente** (`com.pairip.application.Application`,
`com.pairip.licensecheck.LicenseActivity`) más `AppSecurityCheck`
(package + instalador `com.android.vending` / digest de firma).
Pero **no compuerta del catálogo**: el vivo responde HTTP 200 completo
anónimo, sin cabeceras de integridad/firma/auth, dos veces con cuerpo
idéntico, y el incluido abre offline. **No es solo-local: Pedro no
tiene que descargar ni enviar el catálogo por el canal.**

## Método (rotación frente a 1.7.2)

- Sobre: Base64 → XXTEA (DELTA `0x2E0BA747`, palabra de longitud),
  `c_01.decryptMain`. Clave principal y secundaria **rotadas** en
  1.7.4 (StringFog en `c_01.decrypt/decryptMain`); las de 1.7.2 se
  conservan como respaldo para catálogos/campos viejos.
- URL viva **rotada**: la de 1.7.2 responde HTTP 404 (×2). La nueva
  sale del `config_url` descifrado del incluido; la app la guarda en
  la preferencia `_CONFIG_URL` (`LoadDefaultConfig`) y `checkUpdate`
  la descarga tal cual. En el script operativo vive en `LIVE_URL` y
  en `supplied-integrations.json`; **fuera** del JSON de resultado.
- Campos cifrados: ServerIP, ServerCloudFront, ServerHTTP, ProxyHost,
  sUdpObfs, Username, Password, ovpnCertificate, NetworkPayload,
  SquidProxy, SSLSNI, Ovpn_Cert (+ config_url/gh* solo para leer la
  URL, eliminados de la salida). Escaneo genérico recursivo de toda
  hoja Base64 canónica ≥16 caracteres, UTF-8 imprimible estricto;
  sellado conocido/candidato se conserva y se reporta en
  `decryptionStatus` (parcial honesto).
- Limpieza del resultado: fuera APIs de descarga
  (config_url/ghUsername/ghRepoName/ghFilename) y IDs de anuncios
  (BannerId/InterstitialId/RewardedId/AppOpenId). Se quedan WebUrl,
  PremiumKey, redes sociales, credenciales, payloads, SNI, hosts,
  puertos, certificados y JSONsettings.

## Rutas

| Ruta | Estado | Evidencia |
|---|---|---|
| Catálogo vivo | **CONNECTED completo** | GET 200 ×2 idéntico, 67.532 B, SHA `596cf3d0…`, Version 7.6, 39 servidores (13 OVPN/SSL + 13 Hysteria + 8 SSH + 5 Carrier), 18 redes (17 con payload), 262/262 campos cifrados no vacíos, 0 sellados, genérico sin hojas extra |
| Catálogo incluido | **VERIFIED_REAL** | `assets/pphdev.json` 18.105 B, Version 1.0, 3/3, 29/29, 0 sellados |
| Archivo | **sintético verificado, sin sufijo registrable** | Sin extensión/intent propio; abre catálogo crudo (pphdev.json/Servers.js), JSON ya descifrado, campo suelto, Parser -18 y Parser AES (`c_00`, SHA-256 + IV cero, sin llamadas en la app). `.ovpn`/`.conf` estándar y batch v2ray genéricos ya cubiertos. **Falta muestra real** (la app no exporta formato propio) |
| Texto | **sin esquema propio** | Manifiesto sin esquema de la app; vmess/vless/trojan/ss/hy2/tuic/wireguard/socks genéricos ya cubiertos. Nada que registrar |
| Nube | **no existe ruta cloud que conectar** | Sin referencia/ID cloud; PremiumKey es verificación premium, no importación |

## HMAC

Sin HMAC de integridad de archivo/catálogo (XXTEA con palabra de
longitud), sin firma/HMAC de transporte propio (HTTPS GitHub raw) y
sin evidencia de HMAC de autenticación de conexión en el catálogo.

## Herramientas

jadx sobre `base.apk` (OOM al 86 %; clases clave `c_00`, `c_01`,
`XxTea`, `OpenVPNClient`, `AppSecurityCheck` descompiladas) y parser
dex propio de const-strings + StringFog XOR en staging
`analysis-work/dex_class_strings.py`. No se suben APK ni muestras
reales al repo.
