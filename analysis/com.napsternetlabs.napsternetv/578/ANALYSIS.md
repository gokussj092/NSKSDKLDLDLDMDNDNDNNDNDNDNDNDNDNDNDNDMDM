# NPV Tunnel 124.0.38 (578) — CAT 170 repeat update, pending, not deployed

Package `com.napsternetlabs.napsternetv`, repeat update from the
integrated 124.0.37/577 (CAT 169 deployed, HEAD 085f5c96). No
live/supplied catalog route and no card change; file+text app only.
Counts unchanged: apps/cards 232, formats 359, supplied 158, text 162,
CATALOG_VERSION 169->170 once. CAT 170 is pending: not deployed.

## Verified in this APK

- File, text and cloud routes: no decoder change. `.npvs` (NPVS v5
  app-key/passphrase, v5/v6 recipient with `recipientKey`), legacy
  `.npvt`/`.npv4` (`NPVT1`) and `.npvtsub` (`NPVTSUB1`) whitebox, the
  registered text prefixes and the honest `npvtunnel://join`
  recognition (`NPV_CREATOR_SERVICE_RETIRED`) all stay as integrated
  in CAT 169.
- Real app changes in 124.0.38/578: themes/icons, Hysteria2 pin/port
  hopping, SSH rotation, subscription diagnostics, and the Topics
  permission removed. None of them alters a format SP-DECODE opens.
- `sealed:` remains an internal config identity marker, not a
  user-facing format. Not registered.

## Integration

- Manifest/README bumped to 124.0.38/578; this analysis added under
  `analysis/com.napsternetlabs.napsternetv/578/`.
- `CATALOG_VERSION` 169->170 once in
  `cloud/web/lib/server-vpn-catalog.mjs`; version/count assertions in
  the catalog tests updated to 170 with counts unchanged
  (232/359/158/162).
- No decoder, format, text, supplied or card registration changed.
- Real `.npvtsub` sample still missing (synthetic-verified in CAT 169).
- Untouched: switches.json, C0_FORMAT_MATRIX.csv, decoders.json, android/.
- Forensic verdict: DOUBTFUL (unchanged from CAT 169; Topics permission
  removal noted above).
