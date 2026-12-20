# Reproducir

```bash
# Con los dos valores env de build1442 en el entorno privado:
python3 analysis/com.halcon.connect/1442/tools/live_check.py
python3 decoders/Python/apps/Halcon_R_Net/server_catalog_decoder.py > /ruta/privada/catalogo.json
python3 -m unittest discover -s tests -p test_halcon_r_net.py -v
node --test cloud/web/tests/halcon-r-net.test.mjs
```

Cadenas nativas (valores solo en terminal del operador):

```bash
python3 analysis/com.halcon.connect/1442/tools/native_string_extract.py \
  libnative-security.so 8cdec:4cca8 8ce8c:4cce0
```
