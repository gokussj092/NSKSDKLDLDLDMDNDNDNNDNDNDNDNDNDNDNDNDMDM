# Reproducir

```sh
python decoders/Python/apps/Speicers_Pro_VPN/server_catalog_decoder.py -o vivo.json
python decoders/Python/apps/Speicers_Pro_VPN/server_catalog_decoder.py --apk base.apk -o incluido.json
python -m unittest tests.test_speicers_pro tests.test_speicers_spcf1 -v
cd cloud/web && node --test tests/speicers-pro-vpn.test.mjs tests/server-vpn-provider.test.mjs
```

El JSON vivo contiene configuración recuperada: no publicar.
