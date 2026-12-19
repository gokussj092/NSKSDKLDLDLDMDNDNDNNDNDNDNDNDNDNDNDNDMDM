# Reproducir

```bash
python3 decoders/Python/apps/NOYPI_VPN/NOYPI_VPN.py --self-test
python3 decoders/Python/apps/NOYPI_VPN/NOYPI_VPN_archivos.py --self-test
SPDECODE_NOYPI_GITHUB_TOKEN=<token embebido en la app> \
  python3 decoders/Python/apps/NOYPI_VPN/NOYPI_VPN.py --out catalogo.json
python3 -m unittest tests.test_noypi_vpn -v
```

Sin la env, el GET al raw privado devuelve HTTP 404.
