# RESULTS — FNF VPN Pro v2.0 (`noob.fnfvpn.pro`, code 2)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Catalog (live) | **VERIFIED_REAL** | Live fetch 2026-12-07: Version 1.1.57, 23 servers, 118 tweaks, 0 sealed; 3 identical fetches same day; 905 strings reviewed (669 decrypted, 236 plaintext-by-design) |
| `.fnf` file | **VERIFIED_SYNTHETIC** | Round-trip 2/2 on synthetic profiles; **UNVERIFIED vs a real exported `.fnf` file (none exists yet)** |
| Text links (vmess/vless/trojan/ss) | **VERIFIED_SYNTHETIC** | Parsed with synthetic example links; no intent-filter in the manifest (verified finding) |
| SSH login (catalog or profile) | **PENDING** | Only the catalog was decrypted; no login attempted |

## Tests run (2026-12-07, venv `~/workspace/.venv-mehaf/bin/python`, Python 3.12.3, pycryptodome 4.6.0)

- `python -m unittest discover -s analysis/noob.fnfvpn.pro/2/tests`:
  **20 passed in 0.03 s** (catalog mode-5 XTS round-trip + field decrypts
  mode 0/1, plaintext-by-design passthrough, tampered/truncated/
  empty/garbage negatives, `.fnf` encode/decode round-trip +
  mode-0 inner value + tampered/truncated/garbage/wrong-prefix
  negatives, text-link parses + unsupported-scheme negative,
  fixture schema).
- `FNFVPNPro_archivos.py --selftest` (tools/ copy): **OK 2/2**.
- Live verification (batch analyst, same venv): catalog fetch →
  Version 1.1.57, 23 servers, 118 tweaks, 0 sealed; `--parse`
  reproduces the Unicorn-oracle decrypt byte for byte.
- `py_compile` on every new Python file in this delivery: **OK**.

## Known limits

- The `.fnf` decoder is round-trip only. A real `.fnf` exported by
  the app is still needed to confirm it end to end.
- The live catalog endpoint 403s the Python-urllib User-Agent; the
  client sends the Dalvik UA as the app does.
- NoobCrypt modes 3 and 4 exist in the native code but no catalog
  field uses them; they are implemented but untested against live
  data.
- Verification ran with pycryptodome 4.6.0; the worker image pins
  3.23.0. The AES/ChaCha calls used are API-stable across both, but
  the coordinator should run the worker suite against 3.23.0.

## Auditoría HMAC de conexión (política §2.2)

Registro `connection_authentication` (MANIFEST.json): estado
**NOT_OBSERVED**. Alcance revisado: descarga/descifrado del
catálogo + descifradores de fichero y texto únicamente. No se
observó ningún HMAC de autenticación de conexión VPN en el
material revisado; no se intentó ningún login en vivo ni se trazó
ningún handshake de conexión. La extracción del catálogo no
certifica la autenticación de la conexión VPN; la auditoría es una
comprobación documental separada, no una prueba ni un adaptador
nuevos. Algoritmo, verificador y procedencia: desconocidos / no
observados. La pregunta de autenticación de conexión queda
**UNCONFIRMED** más allá del alcance revisado. Sin secretos,
claves, tokens ni salidas de hooks en este expediente.

## Note on the batch-33 script's self-test values

The batch-33 `FNFVPNPro_archivos.py --selftest` built its synthetic
profile from a real live-catalog server (real host, username and
password). Those values are real server credentials and must not
reach Git (policy §3). The `tools/` copy in this dossier sanitizes
exactly those values to fictitious ones (`test.invalid`,
`synthetic-user`, `synthetic-pass`); the round-trip logic is
unchanged and `--selftest` still passes 2/2. **Coordinator:** the
integrated decoder
(`decoders/Python/apps/FNF_VPN_Pro/FNFVPNPro_archivos.py`) must
carry the same sanitization, so that the integrated copy and this
`tools/` copy stay byte-identical. The other two `tools/` copies
(`FNFVPNPro.py`, `FNFVPNPro_texto.py`) are byte-identical to the
batch-33 scripts (SHA-256 verified at staging).
