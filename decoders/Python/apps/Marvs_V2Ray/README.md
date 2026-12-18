# RH Tunnel Secure (Marvs V2Ray) — RHV1 / código 22

Paquete `vpn.marvs.v2ray`. En Play/APKPure figura como **RH Tunnel
Secure** (antes Marvs V2Ray). Ya estaba integrada como `marvs-v2ray`
(CONNECTED, `.bbtun`); la entrega del 2026-12-18 es **repetición del
mismo build** (asset `configfile.json` byte-idéntico al expediente del
2026-11-15), no app nueva ni actualización. No repetir hasta una build
realmente más nueva.

## Catálogo vivo

- `GET https://strongteam.co/api/bbtunnel/bb1.txt`,
  `User-Agent: Go-http-client/1.1`, sin body ni hash.
- Sobre Base64 con una letra ASCII insertada en el índice 3:
  Argon2id (t=3, m=8192 KiB, p=1, 32 B) + AES-256-GCM (AAD=salt).
  Clave en vivo para el sobre, clave de campos para el asset incluido
  y los sobres de campo (valores solo en las constantes del script).
- Verificado 2026-12-18: HTTP 200, 336,865 B, SHA-256
  `94f2cb7fe81d5b8238120750a478334ac5e8d15a0511cffa98b077794f152102`,
  Version **3.34**, **17 servidores / 232 redes**, escaneo genérico
  recursivo de todos los strings: **1,562 sobres / 1,562 únicos,
  1,562/1,562 abiertos, 0 sellados**, nada quitado.
- Asset incluido: Version 1.24, 10/32, 314/314 campos abiertos.
- `decode_fields()` usa escaneo genérico recursivo (sin whitelist):
  un campo nuevo/renombrado no puede quedar sellado en silencio; los
  que no abran se reportan en `stats["failed_fields"]` y el bridge los
  expone en `decryptionStatus`.

## Archivos

- `.bbtun` (`application/x-bbtun`, `.*\.bbtun`, ConfigFileParser):
  mismo sobre, letra marcadora al exportar, clave de archivo primero y
  clave de campos como fallback; JSON plano aceptado; campos internos
  del perfil descifrados recursivamente.
- Estado: **VERIFIED_SYNTHETIC** — falta un `.bbtun` real exportado
  por la app en un teléfono.
- `.sks` excluido.

## Texto

Sin esquema propio; solo `v2rayng://install-config` /
`v2rayng://install-sub` genéricos. Sin prefijo registrado.

## Pruebas

`test_marvs_v2ray.py` (sintético, sin red; requiere vía rápida
argon2-cffi + PyCryptodome): escaneo genérico abre campos
desconocidos/anidados sin quitar claves, un sobre sellado se reporta
por ubicación, falsos positivo plano (SlowDNSKey hex-64) no
cuenta como sobre — ojo: `V2rayUUID` aquí sí trae sobres cortos reales
(60/72/76 caracteres, 15 verificados en vivo), sin exclusión por
longitud, y el perfil `.bbtun` abre sus
campos internos anidados.
