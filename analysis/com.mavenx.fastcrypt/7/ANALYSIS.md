# FastCrypt VPN 1.0.7 (com.mavenx.fastcrypt) - forensic analysis

Verdict: DOUBTFUL. Nobody pays for this analysis, no other app is
recommended; the user chooses. Signed Ghost Developer (@GhostDeve) / SP-DECODE.

Evidence (APK static analysis, 2026-12-24):
- Permissions (37): INTERNET, ACCESS_WIFI_STATE, READ/WRITE_EXTERNAL_STORAGE
  (legacy), AD_ID + ad-services attribution/topics, POST_NOTIFICATIONS,
  RECEIVE_BOOT_COMPLETED, WAKE_LOCK, foreground service. No location,
  camera, microphone, contacts, SMS or phone permissions.
- Trackers/SDKs present in DEX: Google AdMob, Firebase (Analytics/
  Messaging), OneSignal push. Advertising ID permission declared.
- No real-IP lookup endpoint found (no ip-api/ipinfo/ifconfig strings);
  catalog and support links are HTTPS (KDE invent snippet, WhatsApp).
  usesCleartextTraffic=true and allowBackup=true weaken the posture.
- Catalog encryption is AES-256-CBC with static keys embedded in the
  APK and zero IV, unauthenticated: anyone with the APK can read or
  forge the server list, including embedded SSH/proxy credentials.
- Real IP/location, brand/model/Android: not observed being sent by
  app code beyond what AdMob/Firebase/OneSignal SDKs normally collect
  (ad ID, app-set/install identifiers, device model via SDK headers).
