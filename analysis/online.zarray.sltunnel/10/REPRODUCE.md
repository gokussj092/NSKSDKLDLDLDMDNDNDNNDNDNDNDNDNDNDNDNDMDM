# Reproducir

```bash
python3 decoders/Python/apps/SL_Tunnel/SL_Tunnel.py --self-test
python3 decoders/Python/apps/SL_Tunnel/SL_Tunnel_archivos.py --self-test
python3 decoders/Python/apps/SL_Tunnel/SL_Tunnel.py --out catalogo.json
python3 -m unittest tests.test_sl_tunnel -v
```

La descarga por defecto es la firmada de la app (8 tipos v3, sin
token AppCheck: el cliente pasa null y responde completo igual).
