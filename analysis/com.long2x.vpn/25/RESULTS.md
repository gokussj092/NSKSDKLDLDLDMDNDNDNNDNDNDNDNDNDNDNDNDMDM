# RESULTS — LONGX2 VPN 4.1 (`com.long2x.vpn`, code 25)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Text `longx2://` (FJC1) | **VERIFIED_REAL** | Real link supplied by the owner decodes, MAC verifies (SSH profile APPLE-GREEN, host 162.159.140.159:80) |
| Files `.fj` (FJF1) | **VERIFIED_REAL** | 3 real `.fj` from the public catalog repo history (trojan/vmess/wireguard SG) decode, MACs verify |
| Live catalog (FUJI) | **DEAD — NOT REGISTERED** | Repo `hahacrunchyrollls/fujivpn` empty since 2026-09-04 (jsDelivr confirms 0 files on main); `catalog.py` decodes out-of-band blobs only, never fetches |
| FUJI catalog descriptor | **OBSERVED_FROM_CODE** | Constants from the APK; synthetic encode→decode round-trip only, no real sample |
| Icon | **MISSING** | No PNG delivered; no usable icon found on Google Play (search 2026-12-06); none invented |
| `.sks` file format | **VERIFIED_ABSENT** | No `.sks` format in LONGX2 VPN |
| VPN login / connection | **PENDING** | Only files and text were decoded; no login attempted |

## Integration fixes found (2026-12-06)

1. Los docstrings de `fuji_envelope.py` y `file_decoder.py`
   decían FJF1 OBSERVED_FROM_CODE (sin muestra real): actualizado
   a VERIFIED_REAL (3 `.fj` reales, 2026-12-06) en la copia
   integrada.
2. `file_decoder.decode_text()` levantaba `Longx2DecodeError` ante
   un sobre manipulado (fallo de MAC) en vez de devolver None:
   el contrato del text-bridge es None ante fallo (como los demás
   decoders). Corregido en la copia integrada; `decode()`/`run()`
   siguen levantando (ruta de archivo).

## Tests run (2026-12-06, venv Python, stdlib only)

- `tests/test_longx2_vpn.py`: **7 passed** (round-trip `.fj`,
  `.fj` manipulado rechazado, basura rechazada, round-trip
  `longx2://`, `longx2://` manipulado → None, esquema ajeno
  ignorado, `decode_text` directo).
- Smoke en overlay con material REAL (solo local, no se commitea):
  link real del propietario OK, `.fj` trojan SG real OK.
- `py_compile` en todos los archivos Python nuevos/modificados: OK.

## Known limits

- Catálogo en vivo muerto; si el repo se repuebla, `catalog.py`
  ya sabe descifrarlo fuera de banda.
- Los otros 5 archivos `.fj` del árbol público no se probaron
  (mismo sobre, mismo decoder).
- El material real (link + `.fj`) contiene credenciales reales y
  NO se incluye en este dossier ni en el repo.
