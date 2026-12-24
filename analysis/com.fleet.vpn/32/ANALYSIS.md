# Litron VPN 3.6.4 (com.fleet.vpn) - forensic analysis

Verdict: DOUBTFUL. Nobody pays for this analysis, no other app is
recommended; the user chooses. Signed Ghost Developer (@GhostDeve) / SP-DECODE.

Evidence (APK static analysis, 2026-12-24):
- Permissions (47): CAMERA, FLASHLIGHT, QUERY_ALL_PACKAGES /
  GET_INSTALLED_APPS, READ/WRITE_EXTERNAL_STORAGE, AD_ID + ad-services,
  REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, RECEIVE_BOOT_COMPLETED.
  Camera/flashlight/installed-apps are unnecessary for a VPN client.
  No location, microphone, contacts, SMS or phone permissions.
- Trackers/SDKs: AdMob, Firebase Analytics/Crashlytics/Messaging,
  OneSignal. Native catalog opener logs a Firebase Analytics event
  (cfg_open with status/plane) on failure paths.
- No real-IP lookup endpoint found; catalog URLs are HTTPS
  (godtechprime.github.io). usesCleartextTraffic=true, allowBackup=true.
  A cleartext connectivity check host (cp.cloudflare.com) is present
  in the NekoBox/SagerNet base code.
- Catalog encryption improved vs 3.5.9: LTZ3 native seal with MAC
  label, anti-tamper self-checks (maps, APK signing block, data-dir
  ownership, trip/mark files). Still, server credentials ship to every
  install inside the catalog; protection is obfuscation-grade against
  the device owner, not secrecy from users.
- Real IP/location, brand/model/Android: not observed in app code
  beyond AdMob/Firebase/OneSignal SDK collection.
