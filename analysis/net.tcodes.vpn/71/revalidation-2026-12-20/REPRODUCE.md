# Reproducir

```bash
python decoders/Python/apps/24clan_VPN_Lite/24clan_VPN_Lite.py --url --summary
python -m pytest tests/test_cat164_24clan.py -q
```

El primero debe fallar hoy con el cuerpo vacío de 2 bytes; el
catálogo incluido se abre pasando `assets/defconf` del APK como
archivo local al mismo script.
