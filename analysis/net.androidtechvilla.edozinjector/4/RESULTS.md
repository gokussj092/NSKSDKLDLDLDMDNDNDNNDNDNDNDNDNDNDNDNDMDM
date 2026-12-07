# RESULTS — Edoz Injector v1.71 (`net.androidtechvilla.edozinjector`, code 4)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Catalog (live) | **VERIFIED_REAL** | Live fetch 2026-12-07: Version 1.71, 15 servers, 30 tweaks, 0 sealed; re-fetch same day, same counts; `run()` 0.006 s |
| Catalog (bundled `defconf`) | **VERIFIED_REAL** | Version 1.0, 4 servers, 9 tweaks, same password + envelope |
| `.zoba` file | **VERIFIED_SYNTHETIC** | Round-trip 3/3 on synthetic configs; **UNVERIFIED vs a real exported `.zoba` file (none exists yet)** |
| Text links | **VERIFIED_REAL** | No URI scheme exists (verified finding, not a gap) |
| `.ezi` files | **NOT_APPLICABLE** | No `.ezi` handling in this version (zero matches in decompiled sources) |
| SSH login (catalog or profile) | **PENDING** | Only the catalog was decrypted; no login attempted |

## Tests run (2026-12-07, venv `~/workspace/.venv-mehaf/bin/python`, Python 3.12.3, pycryptodome 4.6.0)

- `python -m unittest discover -s analysis/net.androidtechvilla.edozinjector/4/tests`:
  **17 passed in 0.02 s** (catalog envelope round-trip, trailing-comma
  tolerance, tampered/truncated/empty/garbage/no-servers negatives,
  `.zoba` base64 round-trip, raw-bytes round-trip, tampered/truncated/
  garbage/non-JSON negatives, fixture schema).
- Live verification (batch analyst, same venv): catalog fetch →
  Version 1.71, 15 servers, 30 tweaks, 0 sealed; re-fetch same counts.
  `run()` 0.006 s on the 159,621-char live blob.
- `py_compile` on every new Python file in this delivery: **OK**.

## Known limits

- The `.zoba` decoder is round-trip only. A real `.zoba` exported by
  the app (or from the t.me/chizzytribe group) is still needed to
  confirm it end to end.
- The live catalog lives in a public GitHub repo
  (`chrisrepair/Updates`); the author can rotate the password or the
  URL at any time. The decoder then fails loudly (bad padding /
  non-Salted error) instead of inventing data.
- Verification ran with pycryptodome 4.6.0; the worker image pins
  3.23.0. The AES-CBC calls used are API-stable across both, but the
  coordinator should run the worker suite against 3.23.0.

## Auditoría HMAC de conexión (política §2.2)

Registro `connection_authentication` (MANIFEST.json): estado
**NOT_OBSERVED**. Alcance revisado: descarga/descifrado del
catálogo + descifradores de fichero únicamente. No se observó ningún
HMAC de autenticación de conexión VPN en el material revisado; no se
intentó ningún login en vivo ni se trazó ningún handshake de
conexión. La extracción del catálogo no certifica la autenticación
de la conexión VPN; la auditoría es una comprobación documental
separada, no una prueba ni un adaptador nuevos. Algoritmo,
verificador y procedencia: desconocidos / no observados. La
pregunta de autenticación de conexión queda **UNCONFIRMED** más allá
del alcance revisado. Sin secretos, claves, tokens ni salidas de
hooks en este expediente.

## Note on the batch-32 report's CLI flags

The batch-32 `REPORTE.md` describes `EdozInjector_archivos.py
--selftest` (3/3 round-trips) and `--encode`. Those flags exist in
the batch-32 working script but **not** in the staged
`decoders/Python/apps/Edoz_Injector/EdozInjector_archivos.py`, whose
CLI takes only `<file.zoba>` or stdin. The 3/3 round-trip result is
reproduced here through the Python API (`zoba_encrypt_text` →
`decode`, see REPRODUCE.md §3 and `tests/test_edoz.py`), and the
staged worker tests cover the same round-trips through the real
engine. The flag names in the report should not be quoted as the
staged CLI.
