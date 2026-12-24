# Security forensic analysis — XtraVPN 1.0.51 (com.xtravpn.dev)

Verdict: **DOUBTFUL**

Nobody pays for this analysis, no other app is recommended, and the user
chooses. Evidence from static analysis of the supplied .apks
(SHA-256 3be0474c3a72cd839197f6b976245be783eedaf6f9eef820c1cd2d9412bfcf8c),
2026-12-24. No live traffic capture was performed.

## Permissions
21 permissions. No location, camera, microphone, contacts, SMS or phone-state
permission. Notable: AD_ID + AdServices (advertising ID/topics/attribution),
legacy READ/WRITE_EXTERNAL_STORAGE with requestLegacyExternalStorage,
CHANGE_WIFI_STATE, ACCESS_NOTIFICATION_POLICY, FOREGROUND_SERVICE_SPECIAL_USE,
POST_NOTIFICATIONS, WAKE_LOCK, VIBRATE. allowBackup=true. Not debuggable.

## Trackers / SDKs
AdMob (ads + advertising ID), Firebase Analytics and Firebase Messaging
(push). No OneSignal, Crashlytics, AppsFlyer, Adjust or similar found.
Before the tunnel connects, ad/analytics SDKs can see the real IP address,
advertising ID, device model and Android version, as with any app using them.

## Data destinations observed in code
- Per-device custom-code catalog URL (HTTPS): the code is decrypted with the
  Android ID, so the catalog is tied to the device identifier.
- bitbin.it admin-message feed and a cdn.toolsp.site signature-config feed
  (both HTTPS; the sig-config content currently does not decrypt with the
  app's own key and the app falls back to defaults).
- Google ad/analytics endpoints. No cleartext-HTTP IP-check endpoint
  (ip-api/ipify style) found; usesCleartextTraffic is not enabled.

## Encryption
Catalog envelope is modified XXTEA with an embedded shared key; server fields
use AES-ECB / AES-CBC with embedded keys and a Caesar shift. The SSH password
is derived hourly from the username, UTC hour, embedded secrets and slices of
the signing-certificate hash — anyone with the APK can derive the same
passwords, so they are not per-user secrets. This protects against casual
reading, not against analysis.

## Why DOUBTFUL and not SAFE or UNSAFE
No dangerous permissions and no cleartext IP leak were found, but advertising
tracking runs outside the tunnel, backups are allowed, storage access is
legacy-wide, the catalog is bound to the Android ID, and all server
credentials are derivable from the APK itself.

— Ghost Developer (@GhostDeve) / SP-DECODE
