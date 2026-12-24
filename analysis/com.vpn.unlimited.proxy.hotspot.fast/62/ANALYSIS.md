# VPN 1.1.31 (62) — com.vpn.unlimited.proxy.hotspot.fast

CAT169 preparation, 2026-12-24. Not pushed, not deployed.
APKS SHA-256: bc2c95e91a8eaf0997213586251fe76e739b3e0c676664883b524a40d7253863

## Repeat check vs CAT168 (227 apps)

New. No match for package or name in supplied-integrations (152),
file-formats (356) or text-formats (158). Generic name "VPN"; module
freevpnandroid. Shadowsocks-only client (SsVpnService), pairip license
check, minSdk 32 / target 37.

## Routes

- File: none. No import/export, no own extension.
- Text: none. No own scheme; ss:// is not imported by the app.
- Cloud: none. No cloud link/code.
- Live: no server-list endpoint exists in the app. Static embedded
  catalog, complete (below).

## Catalog (verified 2026-12-24, classes6.dex jadx)

- Country picker is UI only: popular 6 (US, Germany, Japan, UK,
  France, Canada) + ~195 countries, CountryItem(name, flagEmoji,
  isFree=true). Selecting a country does not change the config.
- VpnScreen always builds one hardcoded ShadowsocksConfig:
  host 149.22.87.240, port 443, method aes-128-gcm,
  password "shadowsocks", name "[openproxylist.com] JP 1291802"
  (a public proxy-list server, Japan). SsVpnService: 10.0.0.2/24,
  DNS 8.8.8.8, route 0.0.0.0/0, MTU 1500. TCP 443 answered
  2026-12-24.
- 1 server, 5/5 fields open, 0 sealed, complete but static:
  SUPPLIED_STATIC card, manual refresh when a new APK changes the
  embedded server. Time is metered in-app (watch ads for minutes,
  time_expiry_epoch_seconds), premium via RevenueCat.
- Missing: nothing to sample; there is no real file/text/cloud sample
  to request. Card name "VPN" is generic (Pedro decision).

## Forensic security analysis (publishable)

🔍 Security forensic analysis: VPN 1.1.31

❌ Permissions: asks READ_PHONE_STATE and advertising ID, which a VPN
does not need; cleartext HTTP traffic is allowed and backup is on.
❌ Real IP & location: analytics events are POSTed over plain HTTP
(not HTTPS) to a bare-IP sslip.io endpoint, exposing your real IP and
a persistent profile ID to anyone on the network path; a geo-IP lookup
service is bundled.
❌ Device data: persistent profile/device identifiers for analytics
(OpenPanel identify/track), OneSignal push ID, RevenueCat and Firebase
IDs, advertising ID.
❌ Trackers: UXCam session-replay, OpenPanel, OneSignal, Firebase
Analytics/Crashlytics, RevenueCat, and a long ad stack (AdMob,
Facebook Audience Network, Chartboost, Vungle, MBridge, StartApp and
mediation networks). The OpenPanel client secret travels in a header
over HTTP.
❌ Data destinations & encryption: the "global server network" is one
hardcoded public Shadowsocks proxy in Japan whatever country you pick;
all users share the same server and password, DNS goes to 8.8.8.8.
Country selection does not change where your traffic exits.

Verdict: UNSAFE — fake country selection over a single shared public
proxy, plain-HTTP tracking with a client secret, session replay and a
heavy ad/tracker stack.

ℹ️ Nobody pays us for this analysis and we do not recommend any other
app. This is information so you can decide for your own security
whether to keep using it.

— Ghost Developer (@GhostDeve) / SP-DECODE
