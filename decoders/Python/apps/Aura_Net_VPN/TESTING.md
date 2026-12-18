# Aura Net VPN v1.11.06.4 (24) — pruebas

- `tests/test_aura_net_vpn.py`: vectores dorados build 19 (compatibles:
  claves sin rotar), autenticación salt/nonce/ct/tag, sin fallback
  legacy tras autenticar, ruta histórica Ultra/Sandok, worker real,
  entradas inválidas, downloader POST fijo
  (`/api/auranetv2/`, body `hash=xsandokUpdatex`, UA Go), CLI
  autónoma 0600 sin sobrescritura, escaneo genérico en claves nuevas
  + parcial honesto (`decryptionStatus`), asset incluido 1.01 4/663.
- `cloud/web/tests/aura-net-vpn.test.mjs`: tarjeta, icono nuevo
  (46,541 B), broker POST con body y headers exactos.
- Vivo verificado 2026-12-18: POST Version 2.31, 12/693, 510/510
  campos, 0 sellados (dos descargas idénticas). Asset 40/40.
- Pendiente honesto: muestra `.aura` real de teléfono y prueba en
  dispositivo tras despliegue (coordinador/Pedro).
