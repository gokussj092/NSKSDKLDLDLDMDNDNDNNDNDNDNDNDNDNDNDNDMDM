# RESULTS — MSY VPN LITE 11.4.6 (156)

- Vivo 2026-12-18 (dos GET, nonce GCM rotando, JSON idéntico):
  HTTP 200, 3,736 B, catálogo v97, app 157/11.4.7, 2 servidores /
  19 configs, 191/191 campos abiertos, 0 sellados, transporte
  `udpx` preservado.
- Asset `servers.bin` (3,805 B, SHA-256
  `b94e2555fe811c5c62ed0dcae01fc4f9ead2436840cf5784cb78b222c7cc14e9`):
  v70, 1 servidor / 21 configs, 173/173 campos, 0 sellados.
- `tests/test_msy_vpn.py`: 7/7 OK (round-trip adapter, `udpx` y
  claves nuevas verbatim, nada descartado, sin API de descarga en
  el resultado, blob manipulado falla cerrado, clipboard
  import/export, identidad del manifest).
- `msyvpn.py --self-test`: OK.
- Sin cambio de conteos: 184 apps / 329 formatos / 108 supplied.
  Icono existente `msy-vpn.png` 192×192 se conserva (la app solo
  trae icono vectorial).
- Pendiente: ninguno de muestra (no hay archivo/texto); nube de
  comunidad exige cuenta de dispositivo.
