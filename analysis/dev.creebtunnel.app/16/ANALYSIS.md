# ANALYSIS — CreebTunnel 2.6 (`dev.creebtunnel.app`, code 16)

- **App:** CreebTunnel 2.6 (versionCode 16), by Shan Devz / @noob_xman.
  XAPK `CREEB_TUNNEL_2.6_APKPure.xapk` (52,551,197 bytes; SHA-256
  `05fd5ba8df0a9d1c75f817ccaa7bc458c00631eada631e63436d72ad7654d250`,
  matches APKPure). VpnService + Xray core (`libgojni.so`), Hysteria2,
  OpenVPN, SlowDNS. All native libs live in the arm64 split.
- **Fecha:** 2026-12-03 (dossier), 2026-12-06 (integración, CAT 107).
- **Alcance:** catálogo bundled + en vivo + archivos `.cret` + esquemas
  de texto. Sin push, sin despliegue desde este trabajo.
- **Veredicto: PARCIALMENTE COMPLETO. Bundled verificado al 100%
  (MtkNEw 1.0.2: 12 servidores + 10 networks), `.cret` verificado
  sintéticamente, URL en vivo verificada por construcción pero
  descarga en vivo NO confirmada desde una red normal, y 10 campos
  del config "shanz" quedan sellados (la clave no está en el APK).**

> El catálogo bundled es doble: `creebtun.hs` (FileName `shanz`,
> Version 1.1: 1 servidor + 1 red de placeholder) y `shanConfig.zip`
> → `mtk.hs` (FileName `MtkNEw`, Version 1.0.2: **12 servidores
> reales + 10 networks reales**). La URL en vivo del config MTK se
> recuperó de `OpenVPNClient.checkUpdateShan` y descifra limpio con
> la clave y el algoritmo de la app, pero el sandbox bloquea la
> descarga (TLS completa, luego "Empty reply from server").

## 1. Catálogo bundled — VERIFIED_REAL

- **Fuentes:** `assets/creebtun.hs` (doble capa Z5, FileName `shanz`,
  Version 1.1) y `assets/shanConfig.zip` → `mtk.hs` (Base64 →
  AES-256-CBC clave `"mtk"`, FileName `MtkNEw`, Version 1.0.2).
  Ambos reproducidos byte a byte desde el XAPK.
- **shanz (1.1):** 1 servidor placeholder + 1 red placeholder. Los
  campos de conexión del servidor placeholder están cifrados y NO
  abren (ver §4).
- **MtkNEw (1.0.2):** 12 servidores reales + 10 networks reales,
  **0 failed_fields**. Top-level keys: FileName, Version,
  ReleaseNotes, contactSupport, config_url, account_api,
  cloud_get_api, cloud_post_api, AppConfPass, Servers, HTTPNetworks,
  JSONsettings, Ovpn_Cert. Server[0] keys: Name, serverType, FLAG,
  V2rayID, ServerIP, ServerCloudFront, ServerHTTP, Username,
  Password, etc.

## 2. Catálogo en vivo — VERIFIED_BY_CONSTRUCTION (descarga pendiente)

- **Fuente:** `OpenVPNClient.checkUpdateShan` →
  `GET https://box5gspeedpro.mvpn-tunnel.click/uploads/json/7ff3f67a7d2caa8e38e2.json`
  (`User-Agent: Mozilla`, `Accept-Language: en-US,en;q=0.8`,
  `Referer: google.com`; respuesta JSON crudo o una capa Z5).
- **Verificación:** la URL descifra limpio con la clave y el
  algoritmo de la app (verificado por construcción). La descarga
  en vivo NO se pudo confirmar: desde el sandbox el TLS completa y
  el servidor responde "Empty reply from server" (exit 52). No se
  reintentó desde el sandbox; hace falta una corrida desde una red
  normal para confirmar versión y conteos en vivo.
- **El bridge** (`server_catalog_decoder.run()`) descifra la
  respuesta y elimina los 4 endpoints del vendor (config_url,
  account_api, cloud_get_api, cloud_post_api) del resultado (regla
  de Pedro: sin APIs de descarga en el JSON de resultado).

## 3. Crypto — VERIFIED_REAL

- **XXTEA** delta 772515655 (`0x9E3779B9`), clave `"shan"` (campos
  de servidor).
- **AES-256-CBC** IV 0, clave SHA-256(password): claves `"mtk"` /
  `"tknetwork1987"`.
- **Z5** = hex invisible (U+2000–U+200F) → Base64 → AES-256-CBC,
  clave SHA-256 del hex en MAYÚSCULAS de `"shan"`, IV 0. Doble capa
  para `creebtun.hs`, una capa para `.cret` (con strip opcional del
  watermark `"Telegram@noob_xman"`).
- AES-256-CBC implementado en Python puro y verificado contra
  PyCryptodome.

## 4. Campos "shanz" sellados — PENDING (clave no está en el APK)

10 campos del config `shanz` no abren con ninguna clave del APK
(5.633 strings deobfuscados probados como claves en XXTEA / AES /
ChaCha / XOR, 0 aciertos):

- config_url, cloud_get_api, cloud_post_api (top-level)
- ServerIP, ServerCloudFront, ServerHTTP, Username, Password del
  servidor placeholder
- FLAG y SquidProxy de la red placeholder

Al menos un valor (`"9applogo"`) es filler escrito a mano, no
cifrado. El config MTK en vivo abre al 100%, así que esto es baja
prioridad. El decoder los deja como ciphertext y los reporta en
`failed_fields`; el catálogo redactado los reemplaza por
`[REDACTED]`.

## 5. Archivos `.cret` — VERIFIED_SYNTHETIC

- **Formato:** una capa Z5 + strip opcional del watermark
  (`OpenVPNClient.onActivityResult`); JSON crudo también aceptado.
  `Creeb_Tunnel_archivos.py --self-test` hace round-trip con el
  método real de la app (Z5 encrypt) con y sin watermark, más el
  asset real `creebtun.hs`.
- **PENDING:** un `.cret` REAL exportado por CreebTunnel 2.6 en un
  teléfono para confirmación end-to-end. Sin `.sks`.

## 6. Texto — VERIFIED_ABSENT

Sin esquema URI propio (sin deep link en el manifest). Los
servidores V2Ray son `vless://` planos con placeholder `[v2_id]`
resuelto dentro de la app. Nada que registrar.

## 7. Relación con CREEB_VPN / CREEB_INJECTOR

Misma línea de desarrollador (Shan Devz / @noob_xman; mismo CA
OpenVPN "KobZ" que BeeVPN), pero **app distinta**: package,
generación de crypto y formato de archivo diferentes (`.cret` +
AES/Z5 `shan`/`mtk` vs `.crev` + XXTEA `crev`/DEV_CREEB).
Verificado: el decoder de CREEB_VPN **no** abre blobs de
CreebTunnel.

## 8. HMAC / autenticación de conexión

- **Transporte:** la respuesta en vivo es JSON crudo o una capa Z5
  (AES-CBC sin MAC): la capa Z5 NO autentica nada; solo ofusca.
  No se observó HMAC que autentique una conexión VPN.
- **Conexión:** no se intentó ningún login ni conexión VPN en
  vivo; el alcance cubre solo catálogo y archivos.
- **Integridad del material:** los assets bundled se reprodujeron
  byte a byte desde el XAPK (hashes en MANIFEST.json). La URL en
  vivo se verificó por construcción (descifra limpio), no por
  descarga.
- **Nota:** la mera presencia de AES/Z5 no demuestra autenticación
  de conexión. Estado cubre solo el material revisado.
