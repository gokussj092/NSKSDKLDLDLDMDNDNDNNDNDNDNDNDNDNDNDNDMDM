# RESULTS — CreebTunnel 2.6 (`dev.creebtunnel.app`, code 16)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Bundled `creebtun.hs` (shanz 1.1) | **VERIFIED_REAL** | Asset reproducido byte a byte: 1 servidor + 1 red placeholder; 10 campos sellados (clave no en APK) |
| Bundled `mtk.hs` (MtkNEw 1.0.2) | **VERIFIED_REAL** | Asset reproducido byte a byte: 12 servidores reales + 10 networks, 0 failed_fields |
| Live catalog (MTK URL) | **VERIFIED_BY_CONSTRUCTION** | URL recuperada de `OpenVPNClient.checkUpdateShan`; descifra limpio con la clave/algoritmo de la app. Descarga NO confirmada desde red normal (sandbox: TLS completa, "Empty reply") |
| `.cret` files | **VERIFIED_SYNTHETIC** | Round-trip con el método real (Z5 encrypt) con/sin watermark + asset real `creebtun.hs`; falta un `.cret` real exportado en teléfono |
| Proprietary links | **VERIFIED_ABSENT** | Sin esquema URI propio en el manifest; `vless://` planos con placeholder `[v2_id]` |
| `.sks` file format | **VERIFIED_ABSENT** | Sin formato `.sks` en CreebTunnel |
| VPN login / connection | **PENDING** | Solo catálogo y archivos descifrados; no se intentó login |

## Integration fixes found (2026-12-06)

Dos bugs del script del lote 28, ambos en el camino del catálogo
en vivo (no en los assets bundled, que siempre funcionaron):

1. `parse_remote` llamaba a `_json_strict`, que no existe (la
   función se llama `_json_guarded`): el live path fallaba siempre
   con `NameError`. Corregido a `_json_guarded` en la copia
   integrada.
2. `parse_remote` hacía `text.strip()`, que también come U+2000–
   U+200A — caracteres nibble de Z5 (valores 0–10) — y corrompe un
   blob Z5 que empiece/termine con uno (~69% de probabilidad solo
   por el primer carácter). Corregido a `strip(" \t\r\n")`, como el
   resto del archivo.

Ambos se verificaron con el smoke test del bridge (raw JSON + Z5 +
Z5 con watermark).

## Tests run (2026-12-06, venv Python, PyCryptodome 4.4.0)

- `tests/test_creeb_tunnel.py`: **7 passed** (catálogo raw JSON,
  catálogo Z5, catálogo Z5 con watermark, strip de endpoints del
  vendor, negativos vacío/basura, round-trip `.cret`, `.cret` JSON
  plano).
- `tests/creeb-tunnel-remote.test.mjs` (node): **6 passed**
  (DNS/TLS/ruta fija, rechazo de redirect, rechazo de DNS privado,
  broker empaquetado al worker, fuente no disponible → 502,
  validación de resultado del worker).
- Smoke del bridge en overlay: raw JSON + Z5 + Z5 con watermark OK.
- `py_compile` en todos los archivos Python nuevos/modificados: OK.

## Known limits

- La descarga en vivo no está confirmada desde una red normal;
  versión y conteos en vivo pendientes.
- 10 campos "shanz" sellados (clave no en el APK); baja prioridad
  porque el MTK en vivo abre al 100%.
- El catálogo descifrado contiene hosts y credenciales reales y NO
  se incluye en este dossier (solo conteos y nombres de campos).
