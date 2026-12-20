# Reproducir

- `python -m unittest discover -s tests -p test_kays_vpn.py -v`
  (sinteticos v2/v1/KVP3/kvpn1:, lock parcial, bundle, rutas engine).
- `node --test cloud/web/tests/kays-vpn.test.mjs` (protocolo RPC y
  broker con red simulada; deny 429 reintentado, requestable sin pedir).
- Vivo: con los valores SPDECODE_KAYS_* instalados en el env del
  servidor, el broker hace boot+catalogo+payload2 por plug/server.
  No se guardan payloads reales ni secretos en fixtures ni Git.
