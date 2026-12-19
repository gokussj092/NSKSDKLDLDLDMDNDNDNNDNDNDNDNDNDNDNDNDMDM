# Reproducir

```bash
python3 -m unittest tests.test_osp_tunnel -v
python3 decoders/Python/apps/OSP_Tunnel/OSP_Tunnel.py --self-test
python3 decoders/Python/apps/OSP_Tunnel/OSP_Tunnel_archivos.py --self-test
# Vivo (explícito, red, petición original GET + UA Dalvik):
python3 decoders/Python/apps/OSP_Tunnel/OSP_Tunnel.py --out /tmp/osp.json
```
