# Security forensic analysis — Litron Shield 20.0 (litron.shield.vpn)

Verdict: **DOUBTFUL**

Nobody pays for this analysis, no other app is recommended, and the user
chooses. Evidence from static analysis of the supplied .apks
(SHA-256 5c1521722af9e26672188e983d60260e16f726a4538b0fbf465001dfa9ec61ad)
plus emulation of its native catalog opener, 2026-12-24. No live traffic
capture was performed.

## Permissions
44 permissions. Notable unnecessary ones for a VPN: CAMERA, FLASHLIGHT,
QUERY_ALL_PACKAGES / GET_INSTALLED_APPS (can enumerate installed apps),
EXPAND_STATUS_BAR, REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, legacy
READ/WRITE_EXTERNAL_STORAGE, many launcher-badge permissions.
No location, microphone, contacts, SMS or phone-state permission.
allowBackup=true and usesCleartextTraffic=true. Not debuggable.

## Trackers / SDKs
OneSignal (push + in-app messages), Firebase Analytics, Firebase
Crashlytics, AdMob with AD_ID/AdServices. The native catalog opener also
logs a Firebase Analytics event (cfg_open) with the open status. Before the
tunnel connects, these SDKs can see the real IP address, advertising ID,
OneSignal/Firebase installation IDs, device model and Android version.

## Data destinations observed in code
- Catalog: https://godtechprime.github.io/shield21.txt (GitHub Pages).
- OneSignal, Firebase/Google and AdMob endpoints. Telegram link
  t.me/Litronshield. No cleartext-HTTP IP-check endpoint (ip-api/ipify
  style) found, although cleartext traffic is allowed app-wide.

## Encryption / anti-tamper
New LTZ3 catalog envelope opened only by native libltbox.so with
anti-tamper checks (reads /proc/self/maps, verifies base.apk signing/DEX
integrity and data-directory ownership, trip/mark files). Inner per-server
fields still use the old shared-seed AES-CBC carrier. This raises the bar
against casual extraction but the catalog is the same for every user and
was opened completely in analysis (live Version 32.5, 8 servers,
63 networks, no sealed fields).

## Why DOUBTFUL and not SAFE or UNSAFE
No location/mic/contacts access and no cleartext IP leak were found, but
camera + installed-apps enumeration are unnecessary, cleartext is allowed,
backups are allowed, and OneSignal/Crashlytics/AdMob tracking runs outside
the tunnel with persistent identifiers.

— Ghost Developer (@GhostDeve) / SP-DECODE
