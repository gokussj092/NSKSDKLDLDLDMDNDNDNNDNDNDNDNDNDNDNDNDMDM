# Reproducir

```bash
python3 decoders/Python/apps/LuLu_V2Ray_VPN/LuLu_V2Ray_VPN.py --self-test
python3 decoders/Python/apps/LuLu_V2Ray_VPN/LuLu_V2Ray_VPN_archivos.py --self-test
python3 decoders/Python/apps/LuLu_V2Ray_VPN/LuLu_V2Ray_VPN.py --out catalogo.json
```

El GET por defecto es el de la app
(`luluv2rayvpn.xyz/api/app?json=f3442758f88396d1ac9b`), sin
cabeceras de integridad: responde completo igual (UA Dalvik por
defecto de HttpURLConnection; el UA de Python-urllib recibe 403).
