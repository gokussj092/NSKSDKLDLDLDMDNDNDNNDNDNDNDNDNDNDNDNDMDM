# MegaTunnel 1.17.1

Paquete `xyz.tekidoer.mega.tunnel`, build **17** (el `_28_` del nombre
del APKS no es el versionCode). Tarjeta `megatunnel` ya existente en
CAT 148; esta entrega revalida el catálogo y añade archivo/texto.

## Rutas

- **Catálogo vivo completo**: GET sin auth a la fuente fija
  `G2.updater` (GitHub raw `MegaTunnel.js`), verificado 2026-12-18:
  HTTP 200, versión **0.2**, **10 Servers / 124 Tweaks**,
  **210/210 campos ocultos abiertos, 0 sellados**. Sin puerta Play
  Integrity ni catálogo solo-local: no hace falta enviarlo por canal.
- **Archivo `.mega`**: sintético verificado (round-trip con el método
  real); **falta muestra real exportada**.
- **Texto `mega-tun://`**: mismo payload que el archivo, sintético
  verificado; **falta enlace real**.
- **Nube**: no existe ruta cloud de configs que conectar.

## Método

- Catálogo: `Base64(nonce12 || AES-256-GCM || tag16)`, clave
  `G2.confpass` UTF-8 rellenada con ceros a 32 B, sin AAD → JSON.
  Campos internos `Base64 + XOR` repetido con `PW.DEFAULT_KEY`,
  abiertos por **escaneo genérico recursivo sin whitelist** (toda hoja
  Base64 canónica ≥8 cuyo XOR abra a texto imprimible); lo que no abra
  queda codificado y se reporta en `decryptionStatus`. Resultado solo
  datos: fuera `banner_id`/`app_open_id`/`interst_id`/`reward_id`.
- `.mega`/`mega-tun://`: `mega-tun://` + `Base64(nonce12 ||
  AES-256-GCM(clave Y7) || tag16)` → JSON de perfil; `xSaved*` en
  doble Base64 abiertos (salvo `xSavedProxyPort`). Locks, expiry y
  HWIDs se conservan como datos; `isPassLocked` no es puerta
  criptográfica.
- Solo stdlib (AES-256-GCM en Python puro), sin pycryptodome ni
  dependencia de `HTTP_FenixVPN`.

## Uso

```bash
python server_catalog_decoder.py > catalogo.json          # descarga viva
python server_catalog_decoder.py copia_cifrada.txt        # offline
python server_catalog_decoder.py --self-test
python MegaTunnel_archivos.py perfil.mega
python MegaTunnel_archivos.py --self-test
```

Icono: `res/mipmap-xxxhdpi-v4/ic_launcher.png` 192×192, bytes exactos.
Expediente: `analysis/xyz.tekidoer.mega.tunnel/17/`.
