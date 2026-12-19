# Reproducir

```bash
python3 decoders/Python/apps/MK_Tunnel_VPN/MK_Tunnel_VPN.py --self-test
python3 decoders/Python/apps/MK_Tunnel_VPN/MK_Tunnel_VPN_archivos.py --self-test
python3 decoders/Python/apps/MK_Tunnel_VPN/MK_Tunnel_VPN.py --out catalogo.json
python3 -m unittest tests.test_mk_tunnel_vpn -v
```

Los GET por defecto son los de la app
(`mktunnelvpn.xyz/api/v1/config/sync` y
`/api/v1/networks/local?country=BD`), sin cabeceras de
integridad: responden completos igual.
