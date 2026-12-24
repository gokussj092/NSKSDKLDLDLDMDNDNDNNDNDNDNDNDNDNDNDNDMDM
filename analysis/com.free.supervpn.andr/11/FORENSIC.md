# VPN - 2027 1.1.1 (com.free.supervpn.andr) - forensic analysis

Verdict: DOUBTFUL. Nobody pays for this analysis, no other app is
recommended; the user chooses. Signed Ghost Developer (@GhostDeve) / SP-DECODE.

Evidence (APK static analysis, 2026-12-24):
- Permissions (15): CAMERA (QR scan activities present),
  INTERNET, ACCESS_NETWORK_STATE, CHANGE_NETWORK_STATE,
  foreground service, POST_NOTIFICATIONS, AD_ID + ad-services
  attribution/topics, WAKE_LOCK, install-referrer and license
  check. No location, microphone, contacts, SMS or phone
  permissions; minSdk 32.
- Trackers/SDKs in DEX: ThinkingData (sd.springtool.org,
  identify/login with a super-property set including root,
  developerMode, emulator, virtual, vpn, networkCode and
  carrier_code), GameAnalytics, Tenjin (including its
  ImeiRequester code), Facebook SDK, Google AdMob, ML Kit
  barcode. Advertising ID permission declared.
- Real-IP lookup present: https://ipinfo.io/json in app code,
  and routing sends api.ipify.org through the proxy outbound.
  The server therefore can see the real IP before the tunnel,
  and the app itself queries an IP-info service.
- Telemetry report to report.camel-vpn.net/info.php with
  query parameters imei (value is the persisted random UUID,
  not a hardware IMEI in this code path), country (SIM/network
  ISO), lang, mobile (Build.MODEL), pk (package) and version;
  a cleartext HTTP fallback host (re.silentnight.baby/info.php)
  is also in code. usesCleartextTraffic=true and
  allowBackup=true.
- Brand/model/Android: Build.MODEL is sent as "mobile" in the
  report above; SDKs normally also collect model/Android
  version and ad/install identifiers.
- Session config protection is AES-128-CBC with MD5-derived
  key/IV from a trailer carried in the same response, plus an
  HMAC-signed request whose key is embedded in the APK:
  anyone with the APK can fetch and read the same config,
  including the embedded proxy/VLESS credentials.
