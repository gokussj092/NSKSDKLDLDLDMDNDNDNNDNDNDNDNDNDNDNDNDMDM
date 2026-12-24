# NPV Tunnel 124.0.37 (577) — CAT 169 repeat update, not deployed

Package `com.napsternetlabs.napsternetv`, exact repeat of the integrated
124.0.37/577. No live/supplied catalog route and no card change; file+text
app only. Counts: apps/cards 232, formats 358→359 (`.npvtsub`), supplied
158, text 161→162 (`npvtunnel://join` recognition),
CATALOG_VERSION stays 169.

## Verified in this APK

- AndroidManifest intent patterns for `.npvt`, `.npvtsub` and `.npvs`
  (MIME `application/vnd.npvtunnel.config`).
- File-kind detection: `NPVS` magic = SEALED_V1, `NPVO1` = OPEN_V1,
  `NPVT1`/`NPVTSUB1` = LEGACY_NPVT1, anything else unsupported.
- Legacy import strips `NPVTSUB1\n`/`NPVT1\n` and runs one parser:
  comma-separated Base64 payloads, every payload whitebox-decrypted
  (same table/CTR as `decoders/Python/NPVTUNNEL.py`), [0] version int,
  [1] Config list JSON, [2] LockConfig JSON.
- `npvtunnel://join` is classified JoinLink and rejected by the app
  itself: "The creator service was retired. Ask for an .npvs file
  exported from the app." Historical cloud verified 2026-12-24:
  <=123.1 "Import cloud config" by UUID (expiry minutes, delete after
  first access, optional HWID/integrity; endpoint unrecoverable,
  DexProtector-sealed client; current api.npvtunnel.com Creator API
  POST /v1/seal has no download-by-ID, legacy routes 404);
  124.0.1-124.0.22 join links redeemed on each creator's own server
  (POST /v1/redeem, envelope sealed to device key), retired 124.0.23.
  CAT 169 registers recognition only: NPV_CREATOR_SERVICE_RETIRED.
  A bare UUID is never claimed (ambiguous across apps).
- `sealed:` is an internal config identity marker (hash prefix), not a
  user-facing format. Not registered.
- `npvt-ssh://` Base64 JSON and `npvs1:` layers confirmed again.

## Integration

- `.npvtsub` registered cloud (`_C8_FILE_ENGINES`, file-formats.json,
  offlineSupported=false) and bot (`spdecode/registry.py`) to
  `decoders/Python/NPVTUNNEL.py`. Its `NPVTSUB1` route opens the
  complete document (version + every config + lockConfig, all fields;
  a payload that does not decrypt fails the whole file). Legacy
  `NPVT1`/`.npvt` banner output unchanged.
- Synthetic NPVTSUB1 (whitebox-encrypted version + 2 configs +
  LockConfig) round-trips field-for-field in
  `tests/test_cat169_tanda.py::test_npvtsub_complete`. Real `.npvtsub`
  sample still missing.
- Manifest corrected: v5 app-key/passphrase and v5/v6 recipient with
  `recipientKey` implemented, publicKey-only diagnostic, v6
  non-recipient unsupported, extensions `.npvs/.npvt/.npvtsub/.npv4/.npv2`,
  deployment no longer blanket "pending".
- Untouched: switches.json, C0_FORMAT_MATRIX.csv, decoders.json, android/.
