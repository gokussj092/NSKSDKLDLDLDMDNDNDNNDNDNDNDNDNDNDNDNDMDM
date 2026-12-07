# RESULTS — TeamHz Plus 16.1 (`rx.teamhz.plus`, code 161)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Live catalog (servers v393) | **VERIFIED_REAL** | Live fetch 2026-12-03, re-fetch byte-identical: Version 393, 42 servers |
| Live catalog (users v406) | **VERIFIED_REAL** | Live fetch 2026-12-03, re-fetch byte-identical: Version 406, 1 user "miami" |
| Field layer (per-server) | **NOT SOLVED** | 98 sealed AEAD values in the live catalog (ChaCha20-Poly1305; key = substr of an unidentified string). Result is PARTIAL, ENCRYPTED_FIELDS_PENDING |
| `hexsecure://` codec | **VERIFIED** | 6/6 embedded samples in libhexsecure.so decode (HexTunnelDevz, JotchuaDevz19AZ, 64-hex ×2, a73f92a1 ×2) |
| `hexsecure://` end-to-end | **PENDING** | No real link sample from the app; no intent filter in the manifest |
| Bundled assets | **VERIFIED_REAL** | lulu.png v300 (5 servers), r4c8.dat v282 (1 user "sourceus") |
| File formats | **VERIFIED_ABSENT** | No file import/export in the app |
| `.sks` file format | **VERIFIED_ABSENT** | No `.sks` format in TeamHz Plus |
| VPN login / connection | **PENDING** | Only the catalog and the codec were decrypted; no login attempted |

## Integration notes (2026-12-06)

- El bridge acepta el bundle paired
  (`spdecode-teamhz-plus-catalogs-v1`, sources servers/users) o un
  solo blob de servers. El conteo de sellados usa la forma real del
  blob (Base64, ≥32 chars): en el vivo son 98; un valor corto o
  legible (hostname, texto plano) NO se cuenta como sellado.
- Las fuentes alternas de alexa53 usan la misma cadena con otra
  clave no recuperada y NO se registran.

## Tests run (2026-12-06, venv Python, PyCryptodome 4.4.0)

- `tests/test_teamhz_plus.py`: **9 passed** (paired bundle partial
  con 3 sellados, paired bundle sin sellados = completo, blob único,
  negativos vacío/basura, hexsecure round-trip, hexsecure tampered
  → None, esquema ajeno ignorado).
- `tests/teamhz-plus-remote.test.mjs` (node): **6 passed**
  (DNS/TLS/rutas fijas de ambas fuentes, rechazo de redirect,
  rechazo de DNS privado, broker empaquetado paired al worker,
  fuente no disponible → 502, validación de resultado parcial del
  worker).
- Smoke del bridge en overlay: paired bundle + blob único OK.
- `py_compile` en todos los archivos Python nuevos/modificados: OK.

## Known limits

- La capa de campos por servidor no está resuelta; el resultado es
  parcial por diseño (mismo patrón que MM Tunnel / Katiba VPN).
- El catálogo descifrado contiene hosts y credenciales (selladas)
  reales y NO se incluye en este dossier (solo conteos y nombres
  de campos).
