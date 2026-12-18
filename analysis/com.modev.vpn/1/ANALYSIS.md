# AboWaged VPN 1.0 — analysis (com.modev.vpn, versionCode 1)

Revalidation 2026-12-18 on CAT 143 head `17d3792d` (183 apps / 329
formats / 107 supplied). The supplied APKS
(`AboWaged_VPN_1.0_23_xp4f.apks`, SHA-256
`8693e92a55a06543f7388383f076a2129f194c93d005b68d9eb62fbf0c38576d`,
base + arm64/es/xhdpi splits) carries a `base.apk` byte-identical to
the already-integrated build (SHA-256
`ff85b19319a4d36a899c2c344c923b42933933b3a517c5afe834d772db8d4266`),
same package `com.modev.vpn`, versionName 1.0, versionCode 1, minSdk 21,
targetSdk 36. **Repetition, not a new app and not an update**: card
`abowaged-vpn`, `.awg` file route, icon and paired catalog already exist;
no count changes. Do not repeat until a really newer build.

## Catalog (CONNECTED, live revalidated)

- Paired sources, both required: main catalog GET
  `https://raw.githubusercontent.com/th3fre/Testing/refs/heads/main/Elk.txt`
  and UDP picker GET
  `https://raw.githubusercontent.com/janatshaban/REMOTEUPDATER/refs/heads/main/pickerver`,
  broker-packed as `spdecode-abowaged-vpn-catalogs-v1`.
- Live 2026-12-18, two identical downloads per source: main HTTP 200,
  134,444 B, SHA-256
  `c6f769ca9ad39220f97c1f7efe84797261d1ff20144d41fe152a0b891604d50f`,
  Version **4.8.7**, **12 Servers / 254 Tweaks**; UDP HTTP 200, 790 B,
  SHA-256
  `f55faf4c41899b0b973b42a2eefb6bbe8b3a526cc3e2f715173b31708641ebef`
  (unchanged since October), **2 UDP servers**, 4/4 fields.
- Outer: `Base64(XXTEA-custom(JSON))`, LE words, custom delta, trailing
  length word. Fields J: `Base64(AES-256-CBC/PKCS7)`, fixed IV.
- Generic recursive scan, no whitelist: every CBC-shaped envelope
  anywhere opens (736/736 data fields, 0 sealed); the plain
  Base64-looking Tweaks Flag `noob` is not an envelope and stays intact.
  Result JSON is data only: `DefUpdateURL`/`updater`/`cardLink` and the
  five ad-unit IDs (8 envelopes) are dropped. A sealed field would stay
  encoded and be reported in `decryptionStatus` with bundle
  `complete:false` (partial honest, worker `isPartial`).
- Bundled seed `res/raw/noobdev.js`: Version 1.0, 1 Server / 1 Tweak,
  27/27 data fields open, 0 sealed.

## File / text / cloud

- `.awg`: outer `Base64(AES-256-CBC/PKCS7)` IV zero, profile fields F
  `Base64(AES-256-CFB128)`, nested `Server` JSON string with J fields;
  generic scan tries J then F everywhere, `Server` keeps string type.
  `isPassON`/`MyPass` is a post-decryption app lock, preserved, no
  credential prompt. Synthetic golden samples verified; **a real
  exported `.awg` sample is still missing**.
- Text: no own offline-decodable scheme in manifest/DEX; none registered.
- Cloud: no own scheme in manifest/DEX; none registered.

Method evidence from the original integration lives in
`decoders/Python/apps/AboWaged_VPN/ANALYSIS.md`; this expediente records
the 2026-12-18 repetition check and live revalidation. APKS and live
bodies are not committed. No HMAC/authentication claim: CBC/CFB/XXTEA
here have no auth tag; padding/UTF-8/schema checks only.
