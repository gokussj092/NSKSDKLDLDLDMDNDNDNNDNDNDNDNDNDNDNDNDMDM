# ANALYSIS — MSY VPN LITE 11.4.6 (build 156)

Estado: VERIFIED (catálogo vivo y asset; sin ruta de archivo/texto
que verificar). Staging 2026-12-18, sin push, sin bump, sin
despliegue. Base CAT 145 (184 apps / 329 formatos / 108 supplied),
sin cambio de conteos.

## Identidad

- Paquete `com.msyvpn.lite`, versionName 11.4.6, versionCode 156,
  minSdk 32, targetSdk 36, PairIP (`com.pairip.application.Application`).
- APKS `MSY_VPN_LITE_11.4.6_13_ta9e.apks` (2,598,234 B, SHA-256
  `ce48ca244a409fbe7015ad48ee5166fb1a8b50ff0eb075b23a29d308c973ac4b`):
  base.apk (5,023,090 B, SHA-256
  `055e2dd26b81069c0be279fed84eade8a5d4f6083043b5b05fed1d9c8b865d7b`)
  + splits es/xhdpi. Un solo classes.dex, sin librerías nativas.
- **Actualización de la tarjeta existente `msy-vpn`, no app nueva:**
  la integración previa era paquete `com.stunnel.dev` 11.4.1/build
  151 con clases `com.msyvpn.lite.*`; esta build usa ya
  `com.msyvpn.lite` como paquete. Método, endpoint y clave sin
  rotar. No repetir hasta una build realmente más nueva que 156.

## Rutas

| Ruta | Estado | Evidencia |
|---|---|---|
| Catálogo vivo | CONNECTED, completo | GET plano `http://servers.jk5.fun/servers.json`, 200 dos veces, 3,736 B; v97, app 157/11.4.7, 2 servidores / 19 configs, 191/191 campos, 0 sellados |
| Asset | completo | `res/raw/servers.bin` v70, 1/21, 173/173 campos, 0 sellados |
| Archivo | no existe | manifest solo MAIN/LAUNCHER; sin extensión propia (`.msy` es de AR Pro); importar/exportar JSON por portapapeles |
| Texto | sin esquema propio | ningún intent-filter de esquema; clipboard JSON |
| Nube | no conectable | comunidad `/v1/cfg` en `https://ws.jk5.fun` exige cuenta de dispositivo (Bearer uid.secret, AndroidKeyStore); sin enlace de compartido |

## Método

Cuerpo `nonce(12) || AES-128-GCM(ct+tag16)`, clave
`SHA-256(sal de la app)[:16]` (constante en el dex, clase de
seguridad ofuscada). Claves ofuscadas `v_k7/a_v3/a_vn/a_ur/a_mg/
s_nd/c_mx` + `x_*`/`z_*` mapeadas a claro. Hallazgo de esta ronda:
el vivo v97 (para app 157) trae el transporte `udpx`, ausente en el
APK 156, y el decoder anterior descartaba esa config entera
(18/19). Ahora transportes y claves desconocidos se preservan
verbatim en todos los niveles (`z_fi` bool y `z_rr` int defecto 25
confirmados en el dex; `d_it` dentro de `z_dn`; `dns_tune` en
claro). Nada se descarta; el resultado es solo datos.

## Auditoría HMAC / integridad

- Archivos: no hay formato de archivo; el blob GCM autentica con
  tag de 16 B (falla cerrado ante manipulación, probado).
- Catálogo: AES-GCM con tag; sin HMAC separado.
- Transporte: HTTP plano sin TLS (así lo hace la app; broker
  dedicado `downloadMsyVpn`); fallback de la app por socket TCP
  directo a IPs conocidas con `GET /servers.json`.
- Autenticación de conexión VPN: no evaluada (fuera de alcance);
  la API de cuenta usa Bearer de dispositivo, no probada sin
  dispositivo registrado.
