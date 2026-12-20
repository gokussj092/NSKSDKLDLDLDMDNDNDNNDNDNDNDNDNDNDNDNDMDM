# Reproducir
1. Identidad: leer base.apk del .apks (paquete/versión/code/nombre/icono).
2. URL: en el DEX, el descargador llama al método que construye la URL por
   propósito desde arreglos de enteros XOR `(i*29+seed)&255`
   (seed 71 propósito 1, seed 161 propósito 2).
3. Descargar como la app: GET con `Accept: application/octet-stream`
   (UA `SP-DECODE/1.0` o Dalvik; el UA por defecto de Python recibe 403
   de Cloudflare en el host nuevo).
4. Abrir con `decoders/Python/apps/SpeiGo_VPN/server_catalog_decoder.py`
   (propósito 1) y `ssh_catalog_decoder.py` (propósito 2), o
   `tools/probe.py` de este expediente para conteos sin imprimir datos.
5. Tests: `tests/test_speigo_vpn.py` y `cloud/web/tests/speigo-vpn.test.mjs`.
