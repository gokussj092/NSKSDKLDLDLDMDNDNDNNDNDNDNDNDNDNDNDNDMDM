# Nitro Vpn 7.0.0 (com.nntrio.vpn) - forensic analysis

Verdict: DOUBTFUL. Nobody pays for this analysis, no other app is
recommended; the user chooses. Signed Ghost Developer (@GhostDeve) / SP-DECODE.

Evidence (APK static analysis, 2026-12-24):
- Permissions (37): INTERNET, ACCESS_WIFI_STATE, legacy
  READ/WRITE_EXTERNAL_STORAGE, AD_ID + ad-services
  attribution/topics, POST_NOTIFICATIONS, RECEIVE_BOOT_COMPLETED,
  WAKE_LOCK, foreground service, plus many launcher badge
  permissions. No location, camera, microphone, contacts, SMS
  or phone permissions.
- Trackers/SDKs in DEX: Google AdMob, Firebase
  (Messaging/Installations), OneSignal push. Advertising ID
  permission declared.
- No real-IP lookup endpoint found (no ip-api/ipinfo/ifconfig
  strings); catalog is HTTPS (GitHub raw) and support link is
  Telegram. usesCleartextTraffic=true, allowBackup=true and
  requestLegacyExternalStorage=true weaken the posture.
- Many own components exported=true (Launcher/Main/Server
  activities, LaunchVpn, MainReceiver, TunnelVpnService).
- Catalog encryption is AES-256-CBC with static keys embedded
  in the APK and zero IV, unauthenticated: anyone with the APK
  can read or forge the server list, including embedded
  SSH/proxy credentials.
- Real IP/location, brand/model/Android: not observed being
  sent by app code beyond what AdMob/Firebase/OneSignal SDKs
  normally collect (ad ID, install identifiers, device model
  via SDK headers).
