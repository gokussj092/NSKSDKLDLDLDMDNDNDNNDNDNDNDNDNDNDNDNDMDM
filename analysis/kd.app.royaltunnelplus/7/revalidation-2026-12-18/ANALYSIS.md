# ANALYSIS — Royal Tunnel VPN 7.0 revalidation (2026-12-18)

- App: **Royal Tunnel VPN** (`kd.app.royaltunnelplus`), version **7.0**
  (versionCode 7). Existing CONNECTED card `royal-tunnel`; this is a
  **repeat/refresh, not a new app**.
- base.apk SHA-256 `008bffc7…f1eb` is byte-identical to the integrated
  7.0 source APK in the decoder manifest. Do not repeat until a build
  newer than 7.0/code 7.
- Live catalog revalidated 2026-12-18: two byte-identical downloads
  (276.080 B, SHA-256 `70df160d…8425`), **Version 5.43, 29 servers /
  105 tweaks**, 3.235 leaf fields in the decrypted document, 0 sealed.
- CAT 150 refresh: result JSON is data only — download APIs
  (`DefUpdateURL`/`updater`, already stripped) **and ad IDs**
  (`Banner_ID`, `AppOpenAd`, `Interstitial_ID`, `RewardAd_ID`,
  `RewardInter_ID`) no longer leave in the catalog result; stale
  bridge comment ("decoding stays disabled") corrected.
- No Play Integrity/local-only block: anonymous live download answers
  complete, so Pedro does not need to send the catalog via channel.
