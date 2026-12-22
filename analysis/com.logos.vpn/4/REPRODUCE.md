# Reproducir

1. GET al updater GitHub raw `logosvpn`, sin auth.
2. `lagos_vpn.decode_catalog(blob)` -> (doc, stats); el resultado
   público es `lagos_vpn.catalog_output(doc)` (sin APIs ni ad IDs).
3. Archivo/nube: `lagos_vpn.decode(bytes_sup)` (bridge compartido
   `.sup`: Lagos primero, Click Tunnel si el tag GCM no abre).
4. Tests: `python3 -m pytest tests/test_cat167_lagos_vpn.py`.
Sin credenciales reales en tests: todo sintético.
