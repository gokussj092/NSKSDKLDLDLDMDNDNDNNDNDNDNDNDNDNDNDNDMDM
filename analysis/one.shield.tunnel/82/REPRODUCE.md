# Reproducir

```bash
# Catálogo vivo guardado (o --url para descargar el vigente)
python3 decoders/Python/apps/Shield_Tunnel/Shield_Tunnel.py --fields-partial <live.b64>
# Asset del APK
python3 decoders/Python/apps/Shield_Tunnel/Shield_Tunnel.py decoders/Python/apps/Shield_Tunnel/configfile.json
# Tests sintéticos
python3 -m unittest decoders/Python/apps/Shield_Tunnel/test_shield_tunnel_v82.py
```

La vía rápida de campos requiere argon2-cffi + PyCryptodome; el
sobre del catálogo abre con stdlib puro.
