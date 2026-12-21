# HANA PRO VPN 5.0

- App: HANA PRO VPN, package `noob.hanapro.vpntunnel`, versionName 5.0,
  versionCode 5 (split APK: base + arm64_v8a + es + xhdpi).
- Familia NoobDev, misma criptografia nativa que AR PRO VPN 2.0
  (`libovpn3.so`, `NoobCrypt`): KEY32/KEY64 y modos 0-5 identicos.
  - modo 0 AES-256-GCM: campos de servidores y nivel superior.
  - modo 1 AES-256-CBC: campos de tweaks y archivo `.hana`.
  - modo 5 AES-256-XTS: cuerpo del catalogo.
  - modos 2/3/4: ChaCha20 / ChaCha20-Poly1305 / CBC IV determinista
    (modo 3 se usa en el enlace cloud `hana://`).
- Decoder: `hana_pro.py` (solo biblioteca estandar, AES puro en Python).
  CLI: `--url`, archivo crudo guardado, `--hana perfil.hana`,
  `--self-test`.

## Catalogo en vivo — VERIFIED_REAL

- `GET https://arprovpn.win/api/app?json=a35a4dd8838fc4c6dd16`
  GET plano HttpURLConnection, sin cabeceras propias ni autenticacion.
  Cuerpo = Base64 -> XTS modo 5 -> JSON.
- Re-verificado 2026-12-21 (CAT 164, repeticion exacta 5.0/code 5):
  catalogo v7.7.9, 32 servidores, 447 tweaks; 384 campos GCM +
  1992 CBC descifrados, 11991 hojas de salida, 0 campos sellados
  (los 42 aciertos de la heuristica de texto largo son Payload/Sni/
  host/vless/DNSTTKey en claro). Antes, 2026-12-12/13: v7.6.3,
  34 servidores, 426 tweaks, 406 GCM + 1860 CBC, 0 sellados.
  Contraste con captura root: 397/397 campos de `servers.db`
  descifran y son identicos a los 34 del catalogo vivo.
- El dominio anterior de la familia, `jezvpn.xyz`, ya no sirve el
  catalogo (302 a un video); el `DefUpdateURL` dentro del catalogo
  todavia apunta ahi, pero la URL real esta hardcodeada en el APK
  (arprovpn.win) y es la que usa el broker.
- El JSON resultado lleva solo datos descifrados: sin APIs de descarga
  (DefUpdateURL, updater, cardLink) ni IDs de anuncios
  (`catalog_output()` en el script; el bridge lo aplica).

## Archivo `.hana` — VERIFIED_REAL

- Formato: Base64(IV 16 B + AES-256-CBC modo 1 de
  UTF-8("HANA PRO VPN" + JSON perfil)).
- Muestra real exportada verificada 2026-12-12
  (`v2ray_Activated_0_xowx.hana`, 960 B, SHA-256
  `25e4a6f98975fbd54a294d0308718ae7e8a6d4ebea22f09d4b494aa03082520a`):
  abre completo, 35 campos, 0 sellados. El campo `Payload` viene
  cifrado en modo 0 dentro del perfil; `decode_hana` descifra los
  campos internos (modo 0, luego modo 1; el que no abre queda en
  claro) y de-ofusca UUID `NOOB_`, igual que el `.fnf` de la familia.

## Texto `hana://` — identificado, NO registrado (limite honesto)

- `hana://` es un enlace cloud: la config se sube con
  `NoobCrypt.c` (pythoncloud) y el enlace es `hana://` + modo 3 del
  nombre de archivo en la nube. Verificado con un enlace real
  (2026-12-12): el modo 3 abre y devuelve solo el nombre cloud
  (16 hex); la config NO viaja en el enlace, vive en el servidor del
  vendor y la descarga (`NoobCrypt.d`, nativa, endpoint ofuscado en
  `libovpn3.so`) no esta reproducida. Por eso NO se registra como
  prefijo de texto ni en `text-formats.json`: registrarlo prometeria
  un descifrado que hoy no puede completarse. Los enlaces estandar
  vmess/vless/ss/trojan/wireguard ya los cubre SP-DECODE.

## Icono

- `HANA_PRO_VPN.png` / `hana-pro-vpn.png`: `mipmap-xxxhdpi/ic_launcher.png`
  extraido del APK real (192x192, 39,939 B, SHA-256
  `a0274ae3a8cb59ea5dce0abb1846355b30f1de2c4289725b5efa308278ce31b2`). Es byte-identico al icono de FNF VPN Pro
  (misma plantilla NoobDev "JEZ PROXY"); se verifico extrayendolo del
  APK de Hana, no copiandolo de FNF.

## Integracion (CAT 113)

- Tarjeta de catalogo via supplied-integrations (`hana-pro-vpn`,
  CONNECTED): el broker descarga la URL fija y el worker descifra
  offline con `hana_pro.py` (rama `HANA_PRO_VPN` en
  `supplied_bridge.decode_one`, con `catalog_output()`).
- Archivo `.hana` via supplied FILE_ROUTE (rama `HANA_PRO_VPN` en
  `supplied_bridge.file_decode`) + entrada C8 `"hana"` en
  `engine.py` para el inventario; entrada `"hana"` en
  `file-formats.json` (cloud, sin credenciales).
- Sin prefijo de texto (ver limite `hana://` arriba).
