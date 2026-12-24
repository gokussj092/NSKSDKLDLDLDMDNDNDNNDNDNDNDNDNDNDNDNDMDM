# NPV Tunnel 124.0.37 (577) — forensic note

Verdict: DOUBTFUL. Nobody pays for this verdict and no other app is
recommended; the user chooses. Signed Ghost Developer (@GhostDeve) /
SP-DECODE.

Evidence from the APK (static, 2026-12-24):

- Permissions include CAMERA, QUERY_ALL_PACKAGES, READ_BASIC_PHONE_STATE,
  ACCESS_WIFI_STATE and the AdServices AD_ID/attribution/topics set,
  beyond what a VPN tunnel needs (INTERNET, BIND_VPN_SERVICE,
  FOREGROUND_SERVICE, POST_NOTIFICATIONS, WAKE_LOCK).
- Trackers/ads SDKs present: Google AdMob, Firebase Analytics and
  Crashlytics (app-measurement, doubleclick endpoints in DEX strings).
  These can receive device/ad identifiers and usage/crash data; real
  IP, device model and Android version are visible to any endpoint the
  app contacts before the tunnel is up.
- Config protection is real for `.npvs` (authenticated v5 app-key/
  passphrase, v5/v6 recipient ECDH), but legacy `.npvt`/`.npvtsub`
  files use a fixed whitebox table shipped in every copy of the app:
  anyone with the app can open them, so they are obfuscation, not
  secrecy. `npvtunnel://join` creator service is retired.
- No evidence in this pass of traffic being sent outside the tunnel;
  that was not dynamically tested, so the verdict stays DOUBTFUL, not
  SAFE.
