# Reproducir

```bash
python decoders/Python/apps/ProNeet_VPN/server_catalog_decoder.py --usuario
python decoders/Python/apps/ProNeet_VPN/server_catalog_decoder.py --all
PYTHONPATH=cloud/workers/python:. python -m unittest tests.test_proneet_vpn -v
cd cloud/web && node --test tests/server-vpn-catalog.test.mjs
```

Sin secretos ni tokens; las URLs fijas viven en el decoder/broker, nunca
en el JSON de resultado.
