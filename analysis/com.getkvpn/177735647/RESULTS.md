# RESULTS — GTK VPN 1.0.1708 (`com.getkvpn`, code 177735647)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Live catalog | **VERIFIED_REAL** | Live fetch 2026-12-03, two separate fetches byte-identical: 80 servers (50 free + 30 premium), all fields plaintext |
| GTKX handshake path | **VERIFIED_REAL** | ECDH + HKDF + AES-256-GCM reproduced with `--kx`; returns only the lazy list (no credentials) — not used by the broker |
| `/connect` endpoint | **BLOCKED** | Play Integrity gated (live 403 `integrity_required`); not needed, the plain list is complete |
| Proprietary file format | **VERIFIED_ABSENT** | Imports plain standard `.ovpn` only; exports nothing |
| Proprietary links | **VERIFIED_ABSENT** | No URI scheme, no App Link, no `ACTION_VIEW` |
| `.sks` file format | **VERIFIED_ABSENT** | No `.sks` format in GTK VPN |
| VPN login / connection | **PENDING** | Only the catalog was fetched; no login attempted |

## Tests run (2026-12-06, venv Python, PyCryptodome 4.4.0)

- `tests/test_gtk_vpn.py`: **5 passed** (plain catalog, count
  mismatch rejected, not-ok rejected, empty/garbage negatives).
- `tests/gtk-vpn-remote.test.mjs` (node): **6 passed** (DNS/TLS/
  fixed path, redirect refused, private DNS refused, broker sends
  the catalog to the worker, source unavailable → 502, worker
  result validation).
- Smoke del bridge en overlay: synthetic doc + REAL live doc (80
  servers) OK.
- `py_compile` en todos los archivos Python nuevos/modificados: OK.

## Known limits

- No catalog version field in the API; the fetch date is the
  version marker.
- The decrypted live catalog contains real server hosts and
  credentials and is NOT included in this dossier (counts and field
  names only).
