# Bolt Shield 6.0 — forensic security analysis

Verdict: DOUBTFUL. Nobody pays for this analysis, no other app is
recommended; the user chooses. Signed Ghost Developer (@GhostDeve)
 / SP-DECODE. Static analysis of the APK only, 2026-12-24.

Evidence:
- Permissions (33): no location, camera, microphone, contacts, SMS
  or phone. Notable: AD_ID + ACCESS_ADSERVICES_* (advertising ID),
  POST_NOTIFICATIONS, RECEIVE_BOOT_COMPLETED, FOREGROUND_SERVICE_
  SPECIAL_USE, ACCESS_WIFI_STATE, CHECK_LICENSE, plus many launcher
  badge permissions (Huawei/Samsung/Oppo/HTC/Sony) unnecessary for a
  VPN.
- Trackers/SDKs: AdMob (ads + ad ID + AppSet), OneSignal (push,
  api.onesignal.com, own OneSignal ID), Firebase Messaging +
  Installations, Google UMP consent. These receive device/app
  identifiers and push tokens; ad SDKs see the real IP before the
  tunnel connects.
- Real IP/location: no ip-api/ipinfo style cleartext lookup found;
  the catalog is fetched over HTTPS from raw.githubusercontent.com,
  so GitHub sees the real IP at update time. No location permission.
- Device data: no brand/model/Android collection found in app code
  beyond what AdMob/OneSignal/Firebase SDKs normally send.
- Data destinations: GitHub raw (catalog), Google ads/Firebase,
  OneSignal push, Telegram links (t.me/BOLTUDPPRO, t.me/boltshield)
  only as user-opened links. No Telegram bot crash-log exfiltration
  found, no embedded GitHub token.
- Encryption: catalog AES-256-CBC with static passwords and zero IV
  (obfuscation, not secrecy: anyone with the APK opens it, as here).
  usesCleartextTraffic=true and allowBackup=true weaken local/
  network hygiene. Tunnel modes include SSH with payload/SNI/proxy
  and UDP (Hysteria/V2Ray native libs); server credentials are
  shared across users in the public catalog, so the operator (and
  anyone reading the catalog) knows them — do not reuse those
  passwords anywhere else.
- Why not SAFE: ad/push trackers + AD_ID, cleartext allowed,
  backup allowed, shared public credentials, static-key catalog.
  Why not UNSAFE: no dangerous permissions, no cleartext IP leak,
  no hidden exfiltration destination found.
