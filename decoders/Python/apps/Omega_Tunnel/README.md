# Omega Tunnel 1.0

- App: Omega Tunnel, package `com.omega.tunnel`, versionName 1.0,
  versionCode 1 (APKS: base + arm64_v8a + es + xhdpi).
- Familia NoobDev/JEZ (`com.noobdev.vpn`), pero esta build usa
  criptografia Java propia, no los modos nativos NoobCrypt de
  HANA/AR PRO:
  - Cuerpo del catalogo: Base64 -> XXTEA (clave = primeros 16 bytes
    UTF-8 de 33 veces U+3164) -> JSON.
  - Campos top/servidores: AES/CFB/NoPadding (clave SHA-256 de una
    cadena de espacios con comilla y punto, IV fijo).
  - Campos de tweaks: AES/CBC/PKCS7Padding (clave MD5 hex ASCII de
    otra cadena de espacios con punto, IV fijo); `Flag` es el literal
    `NOOB_DEV`.
  - Archivo/perfil: AES-256-GCM (clave = 32 espacios).
- Decoder: `omega_tunnel.py` (solo biblioteca estandar, AES puro en
  Python). CLI: `--url`, cuerpo guardado, `--omega perfil.opdr`,
  `--self-test`.

## Catalogo en vivo — VERIFIED_REAL

- `GET https://raw.githubusercontent.com/uptechvpn/Omega-Tunnel/refs/heads/main/Omega%20Tunnel`
  GET plano HttpURLConnection, sin cabeceras propias ni autenticacion.
  Es el `DefUpdateURL` del seed incluido (`res/raw/noobdev.js`, que
  abre con el mismo XXTEA: v1.0.1, 1 servidor, 1 tweak). El campo
  `updater` del catalogo es el chequeo de version de la app, no el
  catalogo.
- Verificado 2026-12-22 (CAT 167, app nueva, no repeticion):
  catalogo v2.1.1, 3 servidores, 16 tweaks, 410 hojas, 251 no
  vacias, 43 campos CFB + 192 CBC descifrados, 0 sellados. La salida
  `catalog_output()` deja 402 hojas / 166 no vacias.
- El JSON resultado lleva solo datos descifrados: sin APIs de descarga
  (DefUpdateURL, updater, cardLink) ni IDs de anuncios.

## Archivo `.opdr` / `.arewrssdfsd` — sintetico exacto, falta muestra real

- El manifest declara el intent `.*\.opdr`, pero la exportacion de
  esta build escribe el sufijo `.arewrssdfsd` (literal en el dex) y el
  objeto cloud tambien es `seres://<id>.arewrssdfsd`. Se registran
  ambos sufijos para el mismo contenedor.
- Formato: Base64(nonce 12 B + AES-256-GCM(clave 32 espacios, tag
  16 B) de UTF-8("Omega Tunnel" + JSON perfil)). La importacion exige
  el prefijo y valida ExpireDate, RootBlock, DeviceID, PSInstall y
  contrasena; `MyPass` va en claro dentro del sobre, asi que no hace
  falta credencial para descifrar.
- Los campos internos (Payload, SNIHost, ProxyHost/Port, DNSHost,
  UDP*, v2rayConfig/Sni, WireGuardConfig) van cifrados con el mismo
  GCM cuando el TunnelType los usa; `decode_omega` los abre tambien.
- Round-trip sintetico exacto verificado (sobre + campos internos +
  rechazo por manipulacion). Muestra real exportada todavia falta.

## Cloud `seres://` — conectado via broker c35

- La exportacion cloud sube el mismo contenedor a Firebase Storage
  (bucket `omega-eb25a.firebasestorage.app`) como objeto
  `seres://<20 chars [0-9a-z]>.arewrssdfsd`; la importacion lo
  descarga con getDownloadUrl.
- El broker c35 resuelve la referencia por la REST publica de
  Firebase Storage (host fijo, metadatos + token de descarga dentro
  del broker, patron MNR) y entrega los bytes al worker `.opdr`.
  Reglas de lectura publicas verificadas contra el bucket real
  (objeto inexistente: 404, no 403). Falta un enlace real de muestra.
- Registrado en `text-formats.json` como `seres://` kind cloud,
  suffix `opdr`. Los enlaces estandar vmess/vless/ss/trojan/socks/
  wireguard/hysteria2/hy2/tuic ya los cubre SP-DECODE.

## Icono

- `Omega_Tunnel.png` / `omega-tunnel.png`:
  `mipmap-xxxhdpi-v4/ic_launcher.png` extraido del APKS real
  (192x192, 39,939 B, SHA-256
  `a0274ae3a8cb59ea5dce0abb1846355b30f1de2c4289725b5efa308278ce31b2`).
  Byte-identico al icono de HANA PRO VPN (misma plantilla NoobDev);
  se verifico extrayendolo del APK de Omega.

## Integracion (CAT 167)

- Tarjeta de catalogo via supplied-integrations (`omega-tunnel`,
  CONNECTED): el broker descarga la URL fija de GitHub raw y el
  worker descifra offline con `omega_tunnel.py` (rama `Omega_Tunnel`
  en `supplied_bridge.decode_one`, con `catalog_output()`).
- Archivo `.opdr`/`.arewrssdfsd` via supplied FILE_ROUTE (rama
  `Omega_Tunnel` en `supplied_bridge.file_decode`) + entradas C8 en
  `engine.py`; entradas en `file-formats.json` (cloud, sin
  credenciales).
- Cloud `seres://` via c35 (`parseOmegaReference`/
  `importOmegaReference` en `c35-provider.mjs`, kind `omega` en
  `c35-gateway.mjs`, provider `omega-tunnel`).
- Conteos: apps 219->220, formatos 352->354, supplied 144->145,
  texto 153->154, CATALOG_VERSION 166->167. Sin push/despliegue en
  esta tanda (staging).
