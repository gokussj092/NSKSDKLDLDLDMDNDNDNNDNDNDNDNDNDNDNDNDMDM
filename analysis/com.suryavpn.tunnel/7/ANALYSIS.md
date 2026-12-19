# ANALYSIS — Surya Tunnel 1.7 (`com.suryavpn.tunnel`, code 7)

- APKS `SuryaTunnel_1.7_13_9foj.apks` 30998894 B SHA-256
  `677791b5cea49d704e929d11913c785d408f7c80f9f65ab61749ac6f504d8abe`;
  base.apk 16275878 B SHA-256
  `1111752b929b5475b71d3aa2f87a9d3ff9c2e43bf23e0f26e99ebc95c720a1dd`
  (minSdk 28, targetSdk 36; splits arm64/xhdpi).
- **Update, not new, not exact repeat**: 1.6/code 6 already in
  CAT 148 (`.sa` file format, `.st` SPN1 dispatch, SVPN1:-SVPN4:
  text, no supplied card). 1.7 is a newer build.
- Envelope unchanged: manifest intent-filters `.sa`/`.st`;
  dex `SVPN1:`-`SVPN4:` only (no SVPN5), `SPW1`, PBKDF2 120000 in
  Kotlin (`j3/AbstractC1846b.S/n/o`, same SVPN3/4 envelope);
  Go core still `SPN1` + `configDecryptRaw/configEncryptRaw`.
  Label is constructed/obfuscated in the Go core (not a plain
  string in 1.7), so rotation cannot be excluded from strings
  alone — a real 1.7 sample is the proof still missing.
- New in 1.7: short keys `shc`/`ssp`
  (slowDnsHcHandshake/slowDnsSuryaperif) in
  `j3/AbstractC1856l` map + lock sets; decoder now expands them.
- Catalog: none. `cloud_url` default `""`
  (`tunnelapp_cloud_sync`), Cloud Sync fetches a user-pasted URL
  (placeholder `contoh.com/config.json` only). No Play Integrity
  gate observed; no catalog for Pedro to send via channel.
- HMAC audit: NOT_OBSERVED for file/catalog/transport/auth;
  integrity is AES-GCM tags + PBKDF2-HmacSHA256 derivation.
