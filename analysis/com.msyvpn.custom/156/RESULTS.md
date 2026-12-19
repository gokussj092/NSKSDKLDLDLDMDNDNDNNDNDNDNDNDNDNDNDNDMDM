# Resultados — 2026-12-18

- Vivo (dos GET, HTTP 200, 3.736 B, nonce distinto, texto plano
  idéntico): catálogo v97, app 157/11.4.7, 2 servidores,
  19 configuraciones, 191/191 campos hoja, 0 sellados, sin API de
  descarga en el JSON. Antes el parser daba 18 configs (descartaba
  `udpx`); ahora 19/19.
- Asset `res/raw/servers.bin` (3.805 B, SHA-256
  `b94e2555fe811c5c62ed0dcae01fc4f9ead2436840cf5784cb78b222c7cc14e9`):
  descifra a v70, app 151/11.4.1, 1 servidor, 21 configs.
- Archivo/texto portapapeles: sintético verificado (round-trip con
  `z_fi`/`z_rr`); falta export real. Nube comunidad: no conectada
  (cuenta de dispositivo). Catálogo local de Pedro: no necesario
  (GET público sin Play Integrity, verificado dos veces).
- Conteos sin cambio: 184 apps / 329 formatos / 108 supplied.
