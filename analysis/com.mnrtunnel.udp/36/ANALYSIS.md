# MNR TUNNEL PRO 3.2 — análisis (com.mnrtunnel.udp, code 36)

Fecha: 2026-12-18. Base repo: CAT 143, head `17d3792d`
(183 apps / 329 formatos / 107 supplied), verificado vía helper
`scratch-cat143/fetch.py tree` (head completo
`17d3792d3d10956be911721c0488a7f6830d84f1`, 8,567 entradas).
Staging sin push, sin bump de CATALOG_VERSION, sin despliegue.
No se tocaron `switches.json`, `C0_FORMAT_MATRIX.csv`,
`decoders.json` ni `android/`.

## Identidad

- APKS aportado: `MNR_TUNNEL_PRO_3.2_36_312m.apks`, 48,392,113 B,
  SHA-256 `5848dddcfb81b5a78bd2bf141b75023bb739f55fba107586183f488b09cb3233`
  (base + splits arm64/es/xhdpi).
- base.apk 25,057,371 B, SHA-256
  `fce9c580632b0245f33bf494ad6788f9ab24857033a0818a3eb4c03b86b4fab7`;
  classes.dex SHA-256
  `0d6c1f880c13ef49912fc8c01202696ea1910a9ae85608fa01bce49c49a71a80`.
- Manifest binario: paquete `com.mnrtunnel.udp`, versionName
  `3.2`, versionCode 36 (nombre del APKS), actividades
  `com.mnrtunnel.udp.activities.OpenVPNClient/SpashActivity`,
  sin esquema URI propio (solo `https` genérico).
- **App NUEVA, no repetición ni actualización:** en CAT 143 no hay
  tarjeta, supplied, icono, decoder ni expediente para
  `com.mnrtunnel.udp`. La hermana MNR TUNNEL PLUS
  (`com.hamo.vpn` 3.6/code 36 en manifest, `.stp`,
  `mnrtunneludp://`, método devpro/demondevs) es otro paquete y
  otro método; no se tocó. No repetir hasta build realmente más
  nueva que 3.2/code 36.

## Método (DEX, sin ejecutar el APK)

Clases propias sin ofuscar en `com.mnrtunnel.udp.*` (99 clases);
el resto es R8/Kotlin/v2rayng/OpenVPN.

- `FileUtils.e(String)`: Base64-decode (`F7.s`) → `Ve.n(bytes,
  "4669".getBytes(UTF-8))` → resta 4669 dos veces por unidad
  UTF-16. `Ve.n` es XXTEA decrypt: delta 772515655, palabras LE,
  palabra de longitud final, rondas `6 + 52 // n_palabras`.
  Detalle clave: los campos cortos (p. ej. `config_url` →
  `url`, Username → `1`) solo abren con ese conteo; con
  `6 + 52 // (n + 1)` (variante de CreebTunnel) la palabra de
  longitud no valida.
- `FileUtils.NethWs3Dev(String)`: inverso (suma 4669×2 →
  `Ve.q` = XXTEA encrypt `Ve.p` + Base64). Par hide/show.
- Seed: `OpenVPNClientBase.extractZipConfig()` extrae
  `assets/mtkConfig.zip` → `mtk.hs` a filesDir;
  `FileUtils.b()` lee `mtk.hs` (filesDir o asset) y aplica
  `FileUtils.e` una vez → JSON del catálogo.
- Vivo: `OpenVPNClient.onResume()` crea `checkUpdate` con la URL
  fija `https://raw.githubusercontent.com/buttacuore2025/up/refs/heads/main/mnrprojson`
  y `checkUpdate$FetchJSON` hace el GET; al completar, el cuerpo
  pasa por el mismo `FileUtils.e` (onActivityResult/onCreate
  comparten el parseo: Servers/HTTPNetworks/SSLNetworks/
  JSONsettings/Ovpn_Cert/AppConfPass/account_api/upload_*_api).
- Campos internos: el mismo sobre (ServerIP, ServerCloudFront,
  ServerHTTP, Username, Password, ovpnCertificate, Ovpn_Cert,
  NetworkPayload, SquidProxy, SSLSNI, SSLPayload, config_url,
  account_api). Consumidores: `OpenVPNClient.E(JSONObject)`,
  `reLoad_Configs()`, `ConfigUtil.b/e/f/i` (valores guardados en
  prefs también van en este sobre).
- Archivo importado: `onActivityResult` lee cualquier archivo
  elegido como texto (`FileUtils.d`) y aplica `FileUtils.e`.
  Sin sufijo de exportación declarado en manifest/DEX ni esquema
  propio; no se registra sufijo (`.hs` ya es RH Tunnel Lite).
- Texto/nube: sin esquema propio (solo genéricos del núcleo
  v2ray). `config_url`/`account_api` descifran al marcador `url`;
  `cloud_get_api`/`cloud_post_api` vacíos en seed y vivo. No hay
  ruta cloud que conectar; Firebase es solo RemoteConfig/UMP.
- HMAC/integridad: el sobre no lleva MAC (XXTEA + palabra de
  longitud); no hay HMAC de archivo/catálogo ni autenticación de
  conexión derivada de este método. Transporte vivo: HTTPS a
  raw.githubusercontent.com. Sin claves de usuario ni HWID.

## Icono

`res/mipmap/ic_launcher.png` 1011×1011 (byte-idéntico a
`res/drawable/icon_icon.png` e `ic_random.png`), redimensionado a
192×192 para `mnr-tunnel-pro.png` / `MNR_TUNNEL_PRO.png`.
