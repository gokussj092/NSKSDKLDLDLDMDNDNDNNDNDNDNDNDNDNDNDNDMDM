# TAMJ Connect 5.0.18 — forensic security analysis

Verdict: DOUBTFUL. Nobody pays for this analysis, no other app is
recommended; the user chooses. Signed Ghost Developer (@GhostDeve)
 / SP-DECODE. Static analysis of the APK only, 2026-12-24.

Evidence:
- Permissions (14): CAMERA (QR import, justified in-app),
  WRITE_EXTERNAL_STORAGE (legacy, exports to Downloads/TAMJ
  Connect/exports), AD_ID + ACCESS_ADSERVICES_*, POST_NOTIFICATIONS,
  FOREGROUND_SERVICE_SYSTEM_EXEMPTED, CHECK_LICENSE. No location,
  microphone, contacts, SMS or phone.
- Trackers/SDKs: AdMob + UMP consent + AppSet/ad ID only. No
  OneSignal, no Firebase Messaging/Analytics app SDK, no
  AppsFlyer/Adjust/Sentry/Crashlytics found. Ad SDK still sees the
  real IP and ad ID before any tunnel.
- Real IP/location: no cleartext IP lookup. Network utilities use
  HTTPS: cloudflare.com/cdn-cgi/trace and cp.cloudflare.com/
  generate_204 (Cloudflare sees the real IP when the user runs the
  test), dns.google/resolve (Google sees queried names if DoH is
  used), StevenBlack hosts blocklist download. No location access.
- Device data: locked configs can bind to a Hardware ID derived
  from android_id and enforce expiry with a policy clock; that ID
  is shared with whoever created the locked config. No brand/model
  collection found beyond ad SDK norms.
- Data destinations: Google ads; user-configured servers only —
  the app operates no servers and has no catalog/cloud endpoint.
  No Telegram bot, no embedded tokens found.
- Encryption: locked export is genuinely strong on paper
  (AES-256-GCM, random salt/nonces/DEK, native signature-checked
  KEK, AndroidKeyStore re-seal on device). Weak points:
  usesCleartextTraffic=true, per-profile "allowInsecure" TLS
  option, plain tamjconnect://server/ export is only base64 JSON
  (anyone with the link reads every credential), SSH host-key
  checking exists (JSch StrictHostKeyChecking/known_hosts).
  allowBackup=false is correct.
- Why not SAFE: ads/AD_ID, camera+storage permissions, cleartext
  allowed, insecure-TLS option, plain export exposes credentials.
  Why not UNSAFE: no dangerous-permission abuse, no hidden
  exfiltration, no cleartext IP leak, strong locked format.

Signed: Ghost Developer (@GhostDeve) / SP-DECODE.
