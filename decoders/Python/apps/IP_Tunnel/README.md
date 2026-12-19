# IP Tunnel — catálogo (parcial Play Integrity) y archivos exportados

App: **IP Tunnel**, `com.iptunnel.tunnel`, **1.5.5-alpha** (versionCode 55,
minSdk 24, targetSdk 36). Actualización de la tarjeta existente `ip-tunnel`
(antes 1.4.8-alpha/49 CONNECTED); sale de pendientes de APK de Play.
APKS de Play: base + `split_config.arm64_v8a` (16 `.so`: gojni, hysteria,
ovpncli, ck-ovpn-plugin, dns, startdns, mmkv, tun2socks/tun3socks, socks,
pdnsd, applovin, unitycoherence, androidx.graphics.path,
datastore_shared_counter, toolChecker) + `split_config.xhdpi` (sin `.so`).

## Catálogo vivo — PARCIAL honesto (Play Integrity/sesión)

`GET https://iptunnel.internetshub.com/api/v2/index.php?action=app_config`
con cabeceras exactas de la app (UA Dalvik, `X-App-Id: iptunnel-android`,
`X-App-Device` MD5 32 hex, `X-App-Ts`, `X-App-Nonce` %016x,
`X-App-Auth-Mode: session_v2`, `X-App-Version: 55`, `X-App-Session` solo
con sesión). Verificado en vivo 2026-12-18:

- `X-App-Version: 49` → HTTP 426 `app_update_required`
  (mínimo v1.5.2-alpha/code 52).
- `X-App-Version: 52|53|54|55` sin sesión → HTTP 401
  `{"error":"Unauthorized app request","reason":"missing_session"}`.

La sesión se obtiene en `?action=app_attest` con token de Google Play
Integrity del dispositivo (`yu`/AppSessionAuth, errores
`PLAY_INTEGRITY_*`, renovación `app_session_renew` con grant + clave de
dispositivo). La entrega v2 (`v76.e/z`, `w84`) además exige
`X-App-Catalog-Version: 2`, `X-App-Catalog-Key` (pública RSA
`iptunnel_premium_payload_v1`), `X-App-Catalog-Public` (pública EC P-256
`iptunnel_device_provisioning_p256_v1`) y `X-App-Catalog-Proof` (ECDSA
SHA256withECDSA sobre `iptunnel-catalog-read-v2\n<action>\n<device>\n
sha256(session)\n<ts>\n<nonce>\nsha256(catalogKey)`), y responde sobre
firmado RS256 `{version:2,kid:"k1",payload,signature}` cuyo payload trae
`envelope` RSA-OAEP-SHA1 + AES-256-GCM a la clave RSA de dispositivo;
dentro, `config` es el blob XXTEA de siempre. Sin bypass ni attestation
fabricada: **Pedro tiene que descargar/enviar el catálogo desde el
teléfono por el canal, aunque nunca entre en la app.**

Sin cambios vs build 49: URL, clave XXTEA del catálogo (primeros 16 bytes
de `rt.z`), delta `0x9A7393B4`, catálogo incluido `rt.y`
(`bundled_config.b64`, Version 1.00, 1 servidor UPDATE APP, 1 tweak,
byte-idéntico). Muestra viva anterior guardada (`catalog_sample.b64`,
Version 1.91): 3 servidores, 366 tweaks (151 con Payload), 4.810 campos
hoja tras quitar `AdsSettings`/IDs de anuncios, 0 sellados en escaneo
genérico recursivo. El decoder ahora quita AdsSettings del resultado,
escanea anidados, abre `{config:blob}` y el sobre firmado si trae config
en claro, y reporta `decryptionStatus` sellado honesto si trae envelope
de dispositivo.

Registro propuesto: supplied `ip-tunnel` 49→55,
`CONNECTED`→`PLAY_INTEGRITY_REQUIRED`, `requests: []`, y entrada en
`PENDING_CATALOGS` (tarjeta `remote:null`, desactivada por defecto, como
xj-vpn). Conteos sin cambio: 195 apps / 341 formatos / 119 supplied /
129 texto.

## Archivo

Sin extensión propia ni esquema URI: exporta `ACTION_CREATE_DOCUMENT`,
importa `ACTION_GET_CONTENT`. Contenido Base64(XXTEA(JSON, clave de
exportación verificada en build 55 en `ExportActivity`/`nb2.h`, misma que
49)) con firma RS256 obligatoria al importar (`rt.E=true`, kid `k1`,
misma clave pública RSA). `IP_Tunnel_archivos.py` verifica la firma; no
puede crear una válida. Sintético verificado (round-trip + firma de
prueba); **falta muestra real exportada**. Sin `.sks`, sin sufijo
registrable.

## Texto / nube

- Texto: sin esquema propio (manifiesto solo https/sms/firebase/recaptcha;
  0 `iptunnel://` en strings descifradas). No registrable.
- Nube: existe (`app_cloud_publish` devuelve `key`, `cloud_fetch`,
  `cloud_touch`; export_cloud en ExportActivity) pero **no conectada**:
  falta una clave real de nube y va tras la misma sesión. No pedir
  catálogo por esto; sí una clave real si Pedro quiere conectar nube.

## Uso / tests

```bash
python3 IP_Tunnel.py --url --summary   # hoy: HTTP 401 missing_session
python3 IP_Tunnel.py --file blob.b64 --summary
python3 IP_Tunnel.py --asset --summary # incluido v1.00, 1/1
python3 IP_Tunnel.py --self-test       # 13/13
python3 IP_Tunnel_archivos.py --self-test # 11/11
```

Pendiente: catálogo del teléfono de Pedro por el canal; muestra real
exportada; clave real de nube (opcional). No repetir hasta build > 55.
