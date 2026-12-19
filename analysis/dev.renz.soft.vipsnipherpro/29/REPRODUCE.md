# Reproducir

1. Extraer el `.apks`; `base.apk` → `res/aa/d.js` (catálogo incluido)
   y `res/i/cb.png` (icono).
2. `python3 server_catalog_decoder.py d.js` en
   `decoders/Python/apps/VIP_Snipher_Pro/` (PyCryptodome): Version
   3.0.22, 14/280, sin `decryptionStatus`.
3. Vivo: GET autenticado a la fuente fija del provider con
   `SPDECODE_VIP_SNIPHER_AUTHORIZATION` provisionado por el operador;
   sin autorización la fuente responde 404.
