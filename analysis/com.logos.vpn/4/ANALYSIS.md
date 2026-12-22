# LAGOS VPN 4.0 (com.logos.vpn) — CAT 167 same tanda

APKS 51 MB, SHA-256 4490b3c470fe0ad5b8641e0f27ae3e4daac89863dc00f8d09611552be6b8094e;
base.apk 3db9ee0fab770ade4e0e517fa663db82b9758045949fb2467dbc15405741933f.
versionCode 4, minSdk 23, targetSdk 36. NoobDev/NoobCrypt family
(`com.noobdev.vpn.*`, v2rayNG-derived, Xray/Hysteria2/WireGuard/
SlowDNS/UDP). New app: no lagos/logos.vpn in the CAT 167 roster.

## Live catalog
Seed `res/raw/noobdev.js` (v1.0.1, 1 server/1 tweak) points at the
GitHub raw `logosvpn` updater. Body: Base64 -> XXTEA (non-standard
delta, U+3164 key truncated to 16 B) -> JSON; Servers/top-level
strings AES-CFB128, Tweaks strings AES-CBC/PKCS7, tweak `Flag`
plaintext. Result strips DefUpdateURL/updater/cardLink and ad IDs.
Live 2026-12-22: v2.2.2, 3 servers, 17 tweaks, 248 fields, 0 sealed.

## File / text / cloud
`.sup` = Base64(nonce[12] || AES-256-GCM("LAGOS VPN" + JSON)), key =
32 space bytes; suffix shared with Click Tunnel `.sup`, bridge tries
Lagos then Click (GCM tag decides). Synthetic verified, 24 fields,
0 sealed; real sample missing. The same Base64 body imports as text
(no own prefix). Cloud `sup://<20>` -> Firebase Storage bucket
`logos-8236b.firebasestorage.app`, object `sup:/<id>.asrewfsf`, via
the c35 broker into the `.sup` worker; bucket public-read verified
(missing object 404), real key missing.

## Security forensic (publishable)

- Permissions: INTERNET, network/Wi-Fi state, foreground service,
  notifications, vibration, boot start, CAMERA (QR), external storage
  (to SDK 32), AD_ID and AdServices (attribution/topics), launcher
  badges. No location, contacts, SMS, call log, accessibility,
  device admin or package-install permissions observed. AD_ID/
  AdServices and broad storage are unnecessary for a VPN.
- Real IP / location: the "IP Checker" queries `http://ip-api.com/json/`
  over plain HTTP — real IP and the returned country/city/ISP travel
  unencrypted to a third party and the network. Also uses
  checkip.amazonaws.com, speed.cloudflare.com/meta and Google
  generate_204; reads SIM operator and SIM country. No GPS observed.
- Device data: Android ID (also the `DeviceID` config lock), ad ID
  and hardware fingerprint for anti-tamper; root/Frida/emulator/
  debug detection and signature/store validation (PairIP). No IMEI,
  serial, MAC, contacts or installed-apps list observed.
- Trackers: Google AdMob, Unity Ads, OneSignal, Firebase Analytics
  and Messaging/Installations, Google UMP, Play review/update —
  initialized at app open, before the tunnel, exposing the real IP
  and ad ID to Google and OneSignal.
- Destinations / encryption: catalog and updater from GitHub raw
  (HTTPS), cloud configs in Firebase Storage, Telegram links. But
  `usesCleartextTraffic=true`, `allowBackup=true`, the IP check is
  HTTP, config/catalog "encryption" uses fixed space-derived keys
  and fixed IVs anyone can extract from the APK, and crash logs are
  sent to a Telegram bot whose token and chat_id are embedded in
  the app (anyone can extract and abuse that bot). No permissive
  TrustManager verified; no privacy-policy URL found. Out-of-Play
  update fields exist (`apk_url`/`new_app_download_url`); self
  install not confirmed.

### Verdict: UNSAFE

Real IP sent in cleartext over HTTP to a third party, ad/analytics
trackers active before the tunnel, and crash logs sent to a
Telegram bot with an embedded token. Nobody pays for this analysis
and no other app is recommended; each user decides.
