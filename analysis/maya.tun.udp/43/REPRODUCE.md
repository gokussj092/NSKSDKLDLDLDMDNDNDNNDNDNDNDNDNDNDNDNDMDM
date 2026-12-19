# Reproducir

```bash
python3 decoders/Python/apps/Maya_Tun_Pro/codec.py
python3 decoders/Python/apps/Maya_Tun_Pro/Maya_Tun_Pro_archivos.py --self-test
python3 -m unittest tests.test_mayatun -v
# Catálogo incluido de la build (extraer res/raw/noobdev.js del base.apk):
python3 decoders/Python/apps/Maya_Tun_Pro/server_catalog_decoder.py noobdev.js
# Vivo (hoy 302 a YouTube, falla honesto sin seguir la redirección):
python3 decoders/Python/apps/Maya_Tun_Pro/server_catalog_decoder.py --download
```
