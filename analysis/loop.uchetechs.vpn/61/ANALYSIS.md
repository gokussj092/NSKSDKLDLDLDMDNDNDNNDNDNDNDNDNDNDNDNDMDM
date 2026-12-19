# ANALYSIS — UT Loop Lite VPN (loop.uchetechs.vpn, versionCode 61)

- App: **UT Loop Lite VPN** (`loop.uchetechs.vpn`), version
  **25.12.26** (versionCode 61), code `com.utloop.sshtunnel`
  (SSH injector). Base CAT 150 `9cf736bd` (194 apps / 340 formatos /
  118 supplied / 129 texto): no card/supplied/icon/decoder existed;
  **new app**. Do not repeat until a build newer than 25.12.26/61.
- **No Play Integrity**: no `integrity.properties`, no Firebase
  AppCheck, no `requestIntegrityToken` in dex or manifest (0
  matches); PairIP license check and anti-capture/root lists only.
  Distinct from UT Loop Pro (disabled for Play Integrity). No
  session either: Pedro does not need to send the catalog via
  channel.
- Catalog: `GET https://api.utloop.xyz/v1/ota/config?package=
  loop.uchetechs.vpn` with header `X-Api-Key` whose value lives
  inside the app (StringFog XOR, `core/i.java`). The value is NOT
  in git/chat: supplied `secretHeader` injects it from server env
  `SPDECODE_UTLOOPLITE_API_KEY` (same pattern as Cloud
  Custom/NOYPI; private ZIP for Pedro to integrate manually at
  deploy).
- Envelope `{v:1, data, sig}`: `sig` = SHA256withRSA over `data`
  (app public key, signature valid live); `data` =
  Base64(iv12 || AES-256-GCM), key = const32 XOR
  SHA256(`uch3-l1te-0ta-scheme-v2`). Live 2026-12-18: **Version
  77.5, MinVersion 61, 4 servers + 1,031 tweaks, 28 + 10,408
  fields, 0 sealed** (no username/password in the catalog),
  verified with the staging Node script and again with the
  integrated Python decoder (signature + GCM) against a fresh
  live envelope.
- Bundled OTA blob decrypts to a placeholder ("INTERNET NEEDED TO
  LOAD SERVERS", 1 server/1 tweak): not a usable catalog.
- Result JSON data only: Version/MinVersion/Servers/Tweaks;
  promo `Message*`, `Update*`, `ShowMessage`, `Time` and
  `PremiumRev` dropped.
- No file route (no own extension/file intent-filter), no text
  scheme ("share" shares the app for free time), no cloud route.
  No real sample to request.
