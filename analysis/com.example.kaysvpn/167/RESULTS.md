# Resultados (2026-12-20)

- Catalogo vivo: plugs 2 + servers 1 + requestable 10; payloads
  plugs/servers descifrados 3/3 (vless ws+tls 443) por el broker
  con device propio del servidor, 101 campos hoja en plugs+servers,
  0 sellados entre los abiertos. Boot epoch 1.
- Requestable 10/10 sin asignar: payload2 HTTP 403 "Not assigned"
  tambien con un device ya existente (chequeo de solo lectura, sin
  redimir trial ni usar codigos). Integracion parcial honesta:
  metadata + payloadMissing, decryptionStatus.complete=false.
- Deny 429 "Try again" intermitente en payload2 y deny 409 de reloj:
  el broker reintenta con nonce nuevo/backoff y resincroniza.
- Archivo/texto: sinteticos v2 local, v2 server-key, v1, KVP3 y
  kvpn1: reabren completos; lock v2/v1 parcial explicito (unlock
  online no corre en el worker offline). Falta muestra real .kvpn.
- Sin Play Integrity: Pedro no tiene que enviar el catalogo por el
  canal. Conteos CAT 161: apps 202->203, formatos 346->347,
  supplied 127->128, texto 147->148, CATALOG_VERSION 160->161.
