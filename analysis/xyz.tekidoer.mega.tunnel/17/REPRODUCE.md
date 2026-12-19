# Reproducir

```bash
python decoders/Python/apps/MegaTunnel/server_catalog_decoder.py --self-test
python decoders/Python/apps/MegaTunnel/MegaTunnel_archivos.py --self-test
python decoders/Python/apps/MegaTunnel/server_catalog_decoder.py > catalogo.json
python -m unittest tests.test_megatunnel
```

Verificacion viva: GET a la fuente fija G2.updater (GitHub raw
MegaTunnel.js) con UA MegaTunnel; esperado version 0.2, 10/124,
210/210, 0 sellados (los conteos pueden cambiar si el operador
publica otro catalogo).
