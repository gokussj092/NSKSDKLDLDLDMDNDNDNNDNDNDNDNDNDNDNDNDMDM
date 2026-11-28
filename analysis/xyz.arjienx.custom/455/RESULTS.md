# RESULTS — Custom 1.4 (`xyz.arjienx.custom`, code 455)

## Status matrix

| Target | Status | Evidence |
|---|---|---|
| Live catalog | **VERIFIED_REAL** | Live fetch 2026-11-28: HTTP 200, 1,639 B, 7 links / 7 profiles; 6 backend templates (custom/dnstt/slipstream × gtm/pisowifi) + 1 real OVPN profile ("[JP] TNT No Load", host api.mypocketdoctor.com, DIRECT_PAYLOAD); no credentials in the catalog |
| `.cst` file | **VERIFIED_REAL** | Real sample `__OVPN_STS_NoLoad_0_q450.cst` (1,473 B) decrypted on first try: 1 profile, remarks "🇮🇩OVPN×STS×NoLoad", host smtn.surf2sawa.org, DIRECT_PAYLOAD, OVPN config with CA FBC-2.0; encrypt→decrypt round-trip verified |
| Proprietary links | **VERIFIED_REAL** | Real `.cst` sample link + all 7 live catalog links decode; `z<1-6>` / `<1-6>` / bare-Base64 forms round-trip |
| Xray links | **IDENTIFIED_ONLY** | `vless`/`vmess`/`trojan`/`ss`/`shadowsocks`/`socks`/`hysteria2`/`hy2` identified, not decoded here (SP-DECODE generics cover them) |
| `entries.json` | **VERIFIED_ABSENT** | AndroidKeyStore key (alias arjienx_entries_v1), per-device, not recoverable from the APK; decoder does not touch it |
| `.sks` file format | **VERIFIED_ABSENT** | No `.sks` format in Custom |
| SSH login (catalog or profile) | **PENDING** | Only the catalog and the file were decrypted; no login attempted |

## Tests run (2026-11-28, venv `~/workspace/http-custom-update/venv/bin/python`, Python 3.12.3, cryptography 50.0.2, pycryptodome 4.4.0)

- `python -m unittest discover -s decoders/Python/apps/Custom/tests`:
  **21 passed** (link round-trips levels 1–6, all three payload
  forms, all four schemes, Xray identification, `.cst` fixture +
  round-trip + multi-link + plain-text fallback, truncated/garbage/
  wrong-version negatives, file-decoder CLI subprocess, text
  decoder on all four schemes, catalog decoder result shape, no
  real hosts in fixtures).
- `codec.py selftest`: **3/3 OK** (real `.cst` sample decrypt +
  re-encrypt round-trip; link round-trip; live catalog 7 profiles).
- `file_decoder.py` on the real sample: **exit 0**, 1 profile,
  remarks "🇮🇩OVPN×STS×NoLoad", host smtn.surf2sawa.org.
- `server_catalog_decoder.run()` on live catalog bytes (fetched
  out-of-band, broker-style): **7 profiles**, result keys only
  app/package/versionName/versionCode/profiles — no download URL,
  no raw text, no diagnostics.
- `py_compile` on every new Python file in this staging: **OK**.

## Known limits

- `libcustom.so` / `libnettool.so` are UPX-packed and were NOT
  unpacked; the internal protocol of `libcustom.so` is unknown
  (only its CLI interface). The `.cst` cipher is 100 % Java, so
  this does not affect the decoders.
- The "ONE .CST FILE" multi-config export is unconfirmed (no
  sample yet); the decoder already parses multi-link plaintext.
- The decrypted profile of the real sample contains real
  credentials and is NOT included in this dossier.
- The live catalog has no version marker: a later fetch may return
  different links (the app's own behaviour).
- Verification ran with pycryptodome 4.4.0; the worker image pins
  3.23.0. The AES-GCM calls used are API-stable across both, but
  the coordinator should run the worker suite against 3.23.0.
