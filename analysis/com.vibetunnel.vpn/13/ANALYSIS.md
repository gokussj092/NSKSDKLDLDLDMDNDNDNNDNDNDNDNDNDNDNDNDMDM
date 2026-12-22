# VIBE TUNNEL VPN 3.0 (com.vibetunnel.vpn) — CAT 167, NO integrada

APKS: base.apk 54 MB + splits arm64/es/xhdpi. versionCode 13,
minSdk 23, targetSdk 36, compileSdk 36. PairIP/Play Integrity
(`com.pairip.application.Application`), `allowBackup=true`,
`usesCleartextTraffic=true`, not debuggable. SSH-Custom clone with
inherited v2rayNG core (`com.vibe.sshservice.*`, Go/Hysteria/
tun2socks/DNS natives); modes SSH direct/proxy/SSL/payload, SlowDNS,
UDP, V2Ray. New app (no vibetunnel in the repo), but **not
catalogued**: analysis only, counts unchanged.

## Routes: none integrable today
- File: no config file intent-filters, no open-document/import/
  export UI, no own extension. Inherited v2rayNG link code exists
  but is unreachable from the main UI; V2Ray config arrives inside
  the live catalog.
- Text: no own prefix, no clipboard config import; the only
  ACTION_SEND shares the Play Store link.
- Cloud: no shareable config link/scheme.
- Live: GitHub raw `version.json` (v1.113) + `New gen.json`
  (324541 B, HTTP 200, 2026-12-22) with only `EncServer` (base64,
  243333 B ciphertext), `Nonce`, `Hash`. The envelope is decrypted
  by native Go `Libv2ray.decryptJSON`, whose key is bound to the
  package ("Key unavailable (wrong package)" in the binary); the
  plaintext was not obtained: 0 fields decoded, whole envelope
  (servers + tweaks) sealed, server count unknown. Per-server/
  tweak fields also go through native `decryptString`.
- Conclusion: without a file/text/cloud route and with the live
  catalog native-sealed, it does not meet the catalog rules. No
  decoder script (nothing reproducible without the native key),
  no token extracted. Missing to complete it: a real decrypted
  sample from a device, or an import route the UI does not have.

## Security forensic (publishable)

- Permissions: INTERNET, network state, foreground service
  (+DATA_SYNC/SPECIAL_USE/SYSTEM_EXEMPTED), notifications, wake
  lock, vibration, boot start, launcher badges. Unnecessary for a
  VPN: `READ_PHONE_NUMBERS`/`READ_PHONE_STATE`, AD_ID and
  AdServices attribution/topics, `READ_GSERVICES`, `POWER_SERVICE`.
  No location, contacts, SMS, microphone, camera, accessibility
  or device admin observed.
- Real IP / location: no GPS. Every pre-tunnel destination sees
  the real IP (trackers, catalog, blocklist, ABS check below).
  Inherited code queries speed.cloudflare.com/meta through the
  local proxy when that feature is used; no IP/location send to an
  own server observed in the reviewed Java/Kotlin.
- Device data: model/board/brand/SDK/Android written to the app
  log (send not observed); no IMEI/serial/MAC in own code; ad/
  analytics SDKs use the advertising ID. `SecurityGuard`
  enumerates installed apps against a remote blocklist
  (root/sniffer blocking); sending the list was not observed.
- Trackers: Google AdMob (+UMP), Firebase Analytics/Auth/Cloud
  Messaging, OneSignal (initialized in `onCreate`), Facebook SDK
  metadata, Play Integrity/PairIP — from app start.
- Destinations / encryption: GitHub raw catalog/version (HTTPS),
  `http://lacasitadedanzo.click/blocklist.json` (cleartext; server
  closed without answering in the 2026-12-22 test), the chosen SSH
  server at `http://<sshServer>:7788/api/verify_token`, Telegram
  link, Play Store, AdMob/Firebase/OneSignal endpoints.
  `usesCleartextTraffic=true` with cleartext permitted in the
  network security config. The ABS check sends the app token over
  plain HTTP (`X-App-Token` + JSON body) and **logs the token, the
  response, the decrypted SSH data and username+password in
  cleartext to Logcat**. The live catalog itself is HTTPS plus
  native encryption; local cache uses EncryptedSharedPreferences.
  The bundled privacy policy is the generic "SocksHttp" one (says
  no data collected, "we do not use SSL"), which does not match
  the observed SDKs/traffic. `assets/secrets.properties` /
  `a.properties` carry ad keys/units inside the APK (values not
  reproduced); catalog updates come from a personal GitHub repo;
  no dynamic code download observed in own code.

### Verdict: UNSAFE

Credentials and token travel and are logged in cleartext, phone
permissions a VPN does not need, trackers from startup, and the
bundled privacy policy does not match the observed behavior.
Nobody pays for this analysis and no other app is recommended;
each user decides.
