# Reproducir

```bash
python3 decoders/Python/apps/Safe_Tunnel_VPN/Safe_Tunnel_VPN.py --self-test
python3 decoders/Python/apps/Safe_Tunnel_VPN/Safe_Tunnel_VPN_archivos.py --self-test
python3 decoders/Python/apps/Safe_Tunnel_VPN/Safe_Tunnel_VPN.py --out catalogo.json
python3 -m unittest tests.test_safe_tunnel_vpn -v
```

El GET por defecto usa el token completo histórico; `--url` con el
token de la app 1.5 reproduce el truncado de 20.000 caracteres.
