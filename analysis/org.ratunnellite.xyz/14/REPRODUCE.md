# Reproducir

```bash
python3 decoders/Python/apps/RA_Tunnel/RA_Tunnel.py --self-test
python3 decoders/Python/apps/RA_Tunnel/RA_Tunnel.py --out /tmp/ra.json
python3 -m pytest tests/test_ra_tunnel_lite.py -q
```

Sin secretos en fixtures: el test usa el vector sintetico del self-test
y un sobre anidado construido en el propio test.
