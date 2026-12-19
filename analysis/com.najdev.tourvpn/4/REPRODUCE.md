# Reproducir

```bash
python3 decoders/Python/apps/Tour_VPN/Tour_VPN.py --self-test
python3 decoders/Python/apps/Tour_VPN/Tour_VPN_archivos.py --self-test
python3 decoders/Python/apps/Tour_VPN/Tour_VPN.py --out catalogo.json
python3 -m unittest tests.test_tour_vpn -v
```

El GET por defecto es el de la app
(`kohinurvipvpn.xyz/api/app?json=2b8ef1b8311058d80c49`), sin
cabeceras de integridad: responde completo igual.
