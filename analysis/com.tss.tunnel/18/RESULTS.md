# RESULTS — TSS TUNNEL TS 1.2090 (`com.tss.tunnel`, code 18)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Live catalog | **VERIFIED_REAL** | Live fetch 2026-11-30 (batch22, verified twice): HTTP 200, Version 11.138, 32 free servers (princecf 11, princews 10, princehttp 10, princeudp 1), Premium/Vip/Private 0, 1712 payloads, 0 encoded values remain; encrypt round-trip byte-identical. Integration re-fetch same day: Version 11.141, 1713 payloads, same 32 servers — the feed churns, that is the app's own behaviour |
| Stored `v2.json` | **VERIFIED_REAL** | Bundled asset decoded: Version 9.150, 28 servers, 1361 payloads; encrypt round-trip byte-identical |
| `.ovpn` | **VERIFIED_REAL** | Bundled `prince.ovpn` template parses (directives + inline `<ca>`); profile built from server #0 + payload #0 parses back (6 `remote` lines + substituted payload comment) |
| Proprietary links | **VERIFIED_ABSENT** | No custom URI scheme in the manifest, no vmess/vless/trojan/ss handling. Nothing to register |
| `.sks` file format | **VERIFIED_ABSENT** | No `.sks` format in TSS Tunnel |
| SSH login (catalog or profile) | **PENDING** | Only the catalog and the file were decrypted; no login attempted |

## Auto-fill (Pedro's decision, 2026-11-29)

The live catalog's per-server `username`/`password` are empty
strings; the shared credentials live only in the top-level
`Username`/`Password`. `server_catalog_decoder.run()` fills empty
per-server credentials from those top-level ones after decoding,
so the server-side `auth-user-pass` is complete. A per-server
credential that is already set is **never overwritten**, and the
top-level `Username`/`Password` stay in the result as the catalog
provides them.

**Proof on the live data (fresh fetch 2026-11-30, Version 11.141):**
raw decode (no auto-fill) showed 32/32 Free_servers entries with
empty username+password; after `run()`, 32/32 carry non-empty
credentials equal to the top-level shared ones, 0 encoded values
remain, and the top-level credentials are unchanged in the result.
Unit tests cover the same behavior on synthetic data (fill empty,
preserve preset, fill missing keys, no-op without top-level
credentials).

## Tests run (2026-11-30, Python 3.12.3, stdlib only)

- `python -m unittest discover -s decoders/Python/apps/TSS_Tunnel/tests`:
  **10 passed** (synthetic blob round-trip, auto-fill fills empty,
  auto-fill preserves preset credentials, auto-fill with missing
  keys, auto-fill no-op without top-level credentials, encrypt
  round-trip byte-identical, `.ovpn` build + parse, empty/garbage
  input negatives, no real hosts or credentials in fixtures).
- `tss_tunnel.py --check-catalog` on a fresh live fetch:
  **Version 11.141, 32 free servers, 1713 payloads, OK: no encoded
  value remains**.
- `server_catalog_decoder.run()` on fresh live bytes (fetched
  out-of-band, broker-style): **Version 11.141, 32 free servers,
  1713 payloads, 32/32 auto-filled, 0 encoded values left**.
- `py_compile` on every new/changed Python file in this staging:
  **OK**.

## Known limits

- The live catalog churns (11.138 / 1712 payloads at batch22
  verification, 11.141 / 1713 payloads on the integration
  re-fetch the same day). Server counts and payloads may change on
  any later fetch.
- Credentials rotate with the catalog (bundled v2.json asset v9.150
  carries older credentials than the live catalog). If the key or
  credentials rotate, the decoder fails loudly rather than silently
  returning garbage.
- `libovpncli.so` / `libtoolChecker.so` were not reverse-engineered;
  the decoders cover the catalog/file/`.ovpn` layer, which is 100 %
  Java-layer logic.
- The decrypted live catalog contains real server hosts and
  credentials and is NOT included in this dossier.
