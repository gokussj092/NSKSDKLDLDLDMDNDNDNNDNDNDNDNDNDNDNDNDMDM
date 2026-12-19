# HTTP Tweak 1.8.24/code 652 — análisis

Actualización de la tarjeta existente `http-tweak`
(1.8.17/code 632 → 1.8.24/code 652) sobre CAT 147
(188/334/112/124), sin cambio de conteos, sin push/deploy.

- Identidad: `com.wyrhub.tun`, 1.8.24/652, minSdk 32, targetSdk 37
  (manifest binario). APKS base+arm64+xhdpi.
- Catálogo: JSON público en claro en el repo GitHub de la app
  (`github.public_servers`/`public_tweaks` del `config.ht`
  descifrado). GET 200 dos veces sin cuenta/HWID/token: 5/5 online,
  37/37 campos, 0 sellados; tweaks `{}`. Play Integrity está en el
  dex pero no gatea este catálogo; no es solo-local, Pedro no tiene
  que enviarlo por el canal.
- Archivo `.ht`/`.hts`/`.htb` modo 2 sin rotación: el asset
  `config.ht` del build 652 y el vivo abren con las tablas de
  1.8.17 y re-cifran byte a byte. Modo 6 sin muestra: sellado
  reportado. Rutas `.ht`/`.htb` ya C0; supplied `extensions: []`
  a propósito para no pisar la ruta congelada (modos 1–4).
- Texto `httptweak://`: prefijo confirmado en el config; payload
  Base64 `.ht` sintético, sin intent-filter de esquema; falta
  enlace real. La rama de `text_bridge.py` devolvía el config
  crudo con APIs: corregida a resultado solo datos.
- Nube share-by-code (`/app/share`, `/v1/config/*`): requiere
  cuenta/dispositivo registrado; no conectada, falta código real.
  Catálogo de pago/suscripción tampoco accesible sin cuenta.
- Decoder refrescado: `decode_catalog`/`decode`/`decode_link`,
  escaneo genérico recursivo sin whitelist, sellados en
  `decryptionStatus`, self-tests sintéticos offline (el anterior
  dependía de `samples/config.ht`, ausente del repo).
- Icono 192×192 del APK; `HTTP_Tweak.png` faltaba en el appDir.
