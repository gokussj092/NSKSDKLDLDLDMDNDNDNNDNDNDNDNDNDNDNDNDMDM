# MegaTunnel 1.17.1 — pruebas

- `server_catalog_decoder.py --self-test`: escaneo genérico abre campo
  conocido y campo futuro; IDs de anuncios fuera del resultado.
- `MegaTunnel_archivos.py --self-test`: round-trip `.mega` y
  `mega-tun://`, doble Base64 de `xSaved*`, puerto intacto.
- Cuerpo vivo guardado (2026-12-18, SHA-256 en manifest): versión 0.2,
  10 Servers / 124 Tweaks, 210/210 campos abiertos, 0 sellados, sin
  IDs de anuncios.
- Catálogo incluido `res/raw/tekidodata.js`: versión 0.0, 1/1, 2/2.
- Golden histórico `tests/golden/megatunnel_vectors.json`: el vector
  completo sigue coincidiendo byte a byte en contenido; `badField`
  (campo conocido numérico) ahora se conserva como dato en vez de
  fallar, por la regla de escaneo genérico sin whitelist.
- `tests/test_megatunnel.py`: escaneo/sellado, round-trips, manifest.
- Pendiente: muestra `.mega` real exportada y enlace `mega-tun://`
  real; suites completas del repo al aplicar el lote (coordinador).
