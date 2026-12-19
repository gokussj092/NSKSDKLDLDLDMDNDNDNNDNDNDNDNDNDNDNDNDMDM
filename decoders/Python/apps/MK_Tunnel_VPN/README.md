# MK Tunnel VPN 1.0.25 (com.mktunnel.vpn, build 25)

App Flutter (Dart 3.12.1) con PairIP de licencia. App nueva en
SP-DECODE (sin tarjeta/supplied/icono/decoder ni ruta
`.xtun`/`MKCONFIG::`/`XTUN::` en CAT 147). Sin Play Integrity en el
APK; el servidor responde el catálogo completo sin cabeceras de
integridad ni API key, así que el catálogo vivo no es solo-local.

## Catálogo vivo (CONNECTED, parcial honesto por presets locales)

- `GET https://mktunnelvpn.xyz/api/v1/config/sync` — JSON en claro,
  `config_version` 1.2.93, servers all 1 / ovpn 0 / ssh_ws 0 /
  v2ray 1 / slowdns 0 (mismo nodo en all y v2ray),
  `preset_configs` [] y `dns_modes` [] en vivo. 47 campos hoja tras
  retirar `admob`/`update_url`, 0 sellados.
- `GET https://mktunnelvpn.xyz/api/v1/networks/local?country=BD` —
  total 2 redes dinámicas, 28 campos hoja, 0 sellados. El parámetro
  es `country` (no `country_code`); el servidor genera 2 redes por
  país y sin parámetro usa BD.
- Total vivo: 1 servidor / 2 redes, 75/75 campos abiertos, 0
  sellados (verificado 2026-12-18; el hash del sync cambia entre
  lecturas por el campo `load`).
- Parcial honesto: la app trae presets locales en el snapshot Dart
  (73 ids `bd_*`/`ksa_*`/`vip_*`/`ssh_*`…) y `preset_configs` vivo
  viene vacío; no se pudieron extraer del snapshot Dart 3.12 sin
  decompilador compatible. Si se quieren en claro, exportar/compartir
  esas configs desde la app (`MKCONFIG::`/`.xtun`) por el canal.
- Resultado solo datos: se retiran el objeto `admob` y `update_url`.
  Escaneo genérico recursivo sin whitelist: un campo `*_encrypted`
  no vacío o un `XTUN::` embebido se reporta sellado en
  `decryptionStatus`; un `MKCONFIG::` embebido se abre.

## Archivo / texto

- `MKCONFIG::<Base64 estándar del JSON>` — exportación sin bloquear
  y QR; la app lo importa por pegado/escaneo. Se abre completo.
- `.xtun` / `XTUN::<Base64 de {magic:"XTUN2026", iv, data, sig}>` —
  exportación bloqueada generada por el servidor
  (`POST /api/v1/config/encrypt`, locks de HWID/servidor/payload en
  el meta) e importada por la app con
  `POST /api/v1/config/decrypt`. La clave vive solo en el servidor
  (backend compartido XJ Tunnel): sin red es sellado honesto, se
  devuelve el sobre parseado con `decryptionStatus`.
- JSON en claro también se acepta.
- Falta una muestra real `.xtun`/`MKCONFIG::` exportada por la app;
  lo verificado es sintético (round-trip MKCONFIG y sobre XTUN del
  endpoint real de encrypt con config sintética, descifrado por el
  endpoint real de decrypt).

## Nube

`/api/v1/user/custom-servers` es el backup cloud por HWID del
usuario; sin un HWID real no hay nada que conectar (GET con HWID
inventado devuelve `[]`).

## Uso

```bash
python3 MK_Tunnel_VPN.py [--out catalogo.json]
python3 MK_Tunnel_VPN.py --body cuerpo.json
python3 MK_Tunnel_VPN_archivos.py archivo.xtun
python3 MK_Tunnel_VPN_archivos.py "MKCONFIG::<...>"
python3 MK_Tunnel_VPN.py --self-test
python3 MK_Tunnel_VPN_archivos.py --self-test
```

Solo biblioteca estándar de Python.
