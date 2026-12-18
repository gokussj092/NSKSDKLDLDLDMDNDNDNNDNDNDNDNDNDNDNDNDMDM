# Reproducir

Sin red (capturas del lote):

```bash
python3 decoders/Python/apps/AT_NET_VPN/AT_NET_VPN.py at_live.b64
python3 decoders/Python/apps/RNV_Tunnel_VPN/RNV_Tunnel_VPN.py rnvtunnelnew.b64
```

Con red explícita (POST de la app):

```bash
python3 decoders/Python/apps/AT_NET_VPN/AT_NET_VPN.py --url
python3 decoders/Python/apps/RNV_Tunnel_VPN/RNV_Tunnel_VPN.py --url
```

El resumen a stderr trae clave, Version, Servers y Networks; el JSON
completo va a stdout. No guardar el JSON descifrado en Git.
