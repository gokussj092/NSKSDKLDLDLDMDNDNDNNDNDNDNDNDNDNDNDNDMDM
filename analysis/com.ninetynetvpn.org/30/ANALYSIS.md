# 90NET VPN 3.0 — analysis (com.ninetynetvpn.org, versionCode 30)

New app in SP-DECODE. Base CAT 142 head `a0880c15` (182 apps / 328
formats / 106 supplied) had no card, supplied entry, icon, decoder or
`.90net` route for it — only `docs/cloud/VIP_SNIPHER_90NET_HANDOFF_2026_10_31.md`
noting it blocked for lack of a verifiable APK. The APKS supplied
2026-12-18 (`90NET_VPN_3.0_8_51kt.apks`, SHA-256
`43cc85643a9cdfa05fdcddd8243a5f6e9158942f3716caa8b252c0aa6f71643c`)
closes that gap: base + arm64/es/xhdpi splits, minSdk 23, targetSdk 36,
label `90NET VPN`. NoobDev family (`com.noobdev.vpn.*`), LSParanoid
strings, but the catalog method is Java-side, not the native
NoobCrypt catalog of sibling apps — sibling keys were not assumed.

## Catalog (CONNECTED, live verified)

- Fetch: plain GET, no app headers, to the hardcoded
  `https://raw.githubusercontent.com/mrupco/net9vpn0/refs/heads/main/90netold.js`
  (FetchData runnable case 10 from the main activity; HTTP 200
  required, body concatenated line by line, stored in SQLite).
  `updater`/`DefUpdateURL` in the document are the app-update check,
  not the catalog, and are dropped from results.
- Outer: `Base64(XXTEA-custom(JSON))`, delta `0x9A7393B4`, key = first
  16 bytes of UTF-8(33 × U+3164), LE words, trailing length word.
- Fields: E = `Base64(AES-256-CFB128)` key SHA-256 of an 83-char
  space/apostrophe/dot literal, fixed IV (top level + Servers incl.
  nested V2ray/UDP/SlowDNS); F = `Base64(AES-256-CBC/PKCS7)` key
  hex(MD5 of 63-char space/dot literal) ASCII, fixed IV (Tweaks).
  Generic recursive scan: F first (padding authenticates), then E
  (UTF-8 + printable), every Base64-shaped string, no whitelist.
- Live 2026-12-18, two identical downloads: HTTP 200, 202,480 B,
  SHA-256 `95cf99a2d417d610300f228e00240ca95d2051789719892e752094bd64766595`,
  Version `4.0.64`, 37 Servers, 115 Tweaks, 1,820/1,820 field
  envelopes open (440 CFB locations / 1,380 CBC locations), 0 sealed;
  the 115 remaining non-empty strings are the plain Flag `NOOB_DEV`.
- Seed `res/raw/noobdev.js` (2,544 B): Version `1.0.1`, 1 Server,
  1 Tweak, 29/29 fields open, 0 sealed.
- Result JSON drops `DefUpdateURL`, `updater`, `cardLink` and the
  five ad-unit IDs (data only). Sealed fields would stay encoded
  with `decryptionStatus` (partial honest); none observed.

## File `.90net` (synthetic verified, real sample missing)

Export writes `90netVPN_<yyMMddhhmmss>.90net` via NoobCrypt native
mode 1: `Base64(IV[16] || AES-256-CBC/PKCS7(native key, IV,
"90NET VPN" || JSON))`, random IV, app_name prefix, no separator.
Inner profile fields mode 0: `Base64(nonce[12] || AES-256-GCM ct ||
tag[16])`, same native key (`libwg-pro.so` `.rodata`, referenced by
`Nbencrypt`/`Nbdecrypt`). Embedded Server JSON string carries
Name/Flag/Info sealed with the catalog CFB cipher. `isPassON`/`MyPass`
is an app password gate in clear inside the JSON, checked on import.
Generic recursive scan GCM → CBC → CFB. Verified by deterministic
synthetic round-trip; a real exported `.90net` is still missing.

## Text / cloud (not registered, partial honest)

The app uploads the same export bytes to Firebase Storage and shares
`90net://<20 lowercase alphanumerics>.90net`. That is a cloud object
reference, not offline-decodable text; the supplied bridge is offline
and sibling NoobDev apps do not register their cloud prefixes either.
Not registered in text-formats/supplied textPrefixes: it would
promise a broken route. Needs a gateway resolver plus a real cloud
link sample.

## Icon

`res/drawable/icon.png` 675×675 is the 90NET artwork (resized to
192×192). The launcher mipmap is a JEZ PROXY leftover and
`res/drawable/img.png` an ASL Tunnel leftover; neither was used.
