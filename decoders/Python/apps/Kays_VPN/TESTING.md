# Pruebas Kays VPN 0.1.67/code167 (CAT 161)

- `python -m unittest discover -s tests -p test_kays_vpn.py -v`:
  sintéticas .kvpn v2 local, v2 server-key, v1, KVP3 (con/sin
  passphrase y passphrase errónea), kvpn1:, lock v2 parcial honesto,
  bundle de catálogo con requestable payloadMissing y sin
  ads/perfil, rutas file/text/catálogo por el engine aislado.
- `node --test cloud/web/tests/kays-vpn.test.mjs`: protocolo RPC
  (configurado/no configurado, proof HMAC, descifrado payload2,
  deny 409/429, catálogo sin ads/perfil, boot keys, bundle) y
  broker completo con red simulada (plugs/servers abiertos,
  requestable sin pedir, reintento deny 429 con nonce nuevo).

Prueba real separada (2026-12-20, sin guardar datos en fixtures):
boot epoch 1, catálogo plugs 2 / servers 1 / requestable 10,
payloads plugs+servers descifrados 3/3 vless por el broker con
device propio del servidor (101 campos hoja en plugs+servers,
0 sellados entre los abiertos); requestable
10/10 HTTP 403 "Not assigned" también con un device ya existente
(chequeo de solo lectura, sin redimir trial): parcial honesto.
Deny 429 "Try again" intermitente observado y reintentado.
Falta muestra real .kvpn exportada.
