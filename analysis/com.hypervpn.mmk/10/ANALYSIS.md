# MKK Hyper VPN 2.9.3 (com.hypervpn.mmk, code 10) — revalidation

Base: remote `ci/unity-ads-online-qa` @ `0d63c09c` (CAT 157,
200 apps / 344 formats / 125 supplied / 147 text). MKK Hyper was
already integrated from 2.9.2/code 9 (hard-coded provider
`mkk-hyper`, text `mkk://`, no file suffix, no supplied entry).
This is an update/revalidation, not a new app: counts unchanged.

APKS sha256 `4f4485d4...beb` (base + split_config.arm64_v8a only),
Flutter/Dart, `libapp.so` + `libgojni.so`. Icon
`res/mipmap-xxxhdpi-v4/ic_launcher.png` byte-identical to the
integrated icon (sha256 `ea975a36...12e6`, 192x192).

## Routes
- File: none. No own extension, no VIEW/SEND file filter for
  configs (manifest only https/sms/text-plain generic); import is
  clipboard text `CustomKeyDialog`. No suffix to register.
- Text: `mkk://` AES-256-CBC (IV prefix, PKCS7), same key literal
  present in 2.9.3 `libapp.so`; already registered. Real `mkk://`
  sample still pending (synthetic vectors only).
- Cloud: no config cloud import. VIP login / `api_user.json`
  (native channel fields 1/2) is the VIP user list, deliberately
  excluded — not a catalog.
- Live catalog: 4 fixed sources bundled by the broker
  (servers/static/subscriptions/legacy-subscriptions).
  Native channel `com.hypervpn.mmk/x` method `g` fields verified
  in 2.9.3: 0=api_server.json, 1/2=api_user.json,
  3=legacy sub.json, 4=adss.json, 5=payload secret (unchanged,
  value only in the decoder script).
- Play Integrity / App Check: none in any route (only WebView
  integrity strings and ads/Firebase-analytics). Pedro does NOT
  need to download the catalog from the phone via the channel.

## Changes vs 2.9.2 integration
- Version/UA 2.9.2 -> 2.9.3 in both decoders, README and provider.
- `static` source URL: `flashvpn.../static.json` is gone from the
  APK; current static URL in `libapp.so` is
  `blaze-vpn.sgp1.digitaloceanspaces.com/sv.json` (live HTTP 404,
  same as the old one). Updated in decoder + provider.
- New panel mirror `panel.core-gateway.site:8443/api/public/subscriptions`
  returns the same 9-subscription index as Backblaze (timestamps
  format only). Not added as a 5th bundle source: duplicate
  content and the broker rejects non-standard ports.
- Everything else identical: GCM envelope, secret, `mkk://` CBC.

## Live verification 2026-12-19
- servers: HTTP 200, GCM decrypted complete, version 109,
  27 servers (24 VIP, vless/ss clear keys), 109 leaf fields,
  0 sealed.
- subscriptions: HTTP 200, 9 entries, 63 leaf fields, 0 sealed.
  Expansion partial-honest 5/9 (4 dead sources DOWNLOAD_FAILED).
- static: HTTP 404. legacy-subscriptions: HTTP 404.
  Bundle therefore stays `complete:false` honest (2/4 sources).
