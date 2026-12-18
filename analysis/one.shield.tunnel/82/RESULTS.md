# Resultados — One Shield Tunnel build 82 (2026-12-18)

- Vivo: Version **8.64**, **33 servidores / 634 redes**, 1,829
  sobres de campo (únicos = ubicaciones), **1,827 abiertos, 2
  sellados** (`Servers[31].V2rayUUID`, `Networks[567].V2raySNI`).
  PARCIAL honesto; sellados codificados y reportados en
  `decryptionStatus` (el bridge ya marca `shield-tunnel` parcial y
  ahora también llama `decode_fields(workers=4, strict=False)`).
- Asset build 82: Version 1.01, 30/478, 12/12 campos abiertos.
- Respaldo pre-rotación: endpoint viejo Version 7.72, 30/478,
  3,098/3,098 campos abiertos con claves/memoria build 79.
- `.ost` sintético (rotado, pre-rotación, campos, JSON plano) OK;
  falta muestra `.ost` real.
- Tiempos sandbox 1.5 CPU: vivo nuevo completo 4.2 s (workers=4);
  vivo viejo 122 s (m=16384, solo respaldo).
