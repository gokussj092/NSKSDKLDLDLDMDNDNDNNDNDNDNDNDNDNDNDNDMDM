# Reproducir

1. GET al `url_updater` de la semilla (GitHub raw km.js), sin headers.
2. `kumasi_vpn.decode_catalog(texto)` → JSON abierto, sin url/anuncios.
3. Archivo: `kumasi_vpn.decode(bytes_kmv)` (fallback genérico del bridge).
4. Tests: `python3 -m pytest tests/test_cat167_kumasi.py` (o directo).
Sin credenciales reales en tests: todo sintético.
