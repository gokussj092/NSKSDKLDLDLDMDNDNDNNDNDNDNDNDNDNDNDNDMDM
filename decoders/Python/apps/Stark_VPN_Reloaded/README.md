# Stark VPN Reloaded 8.4-rc/code 54

Package `istark.vpn.starkreloaded`. CAT 164, same undeployed tanda.

- Identity: NEW supplied/catalog identity (no card, no supplied entry,
  no text prefix existed on remote base 6674a67c); the `.stk` file
  format was already registered as "Stark VPN" with the legacy
  `decoders/JavaScript/stk.js` decoder, so formats do not change.
  The APK is byte-identical to the copy received 2026-11-27, which was
  never integrated; it is not a repeat of an integrated build.
- File: `.stk` export/import. Base64(XXTEA(JSON)) wrapper
  `{"config": "<profile JSON>"}`; `stark_vpn_reloaded.py` opens every
  field (unknown fields and `creator_note` kept, nested JSON parsed).
  Synthetic .stk verified 2026-12-20: 15 leaf fields, 0 sealed,
  cross-checked with the legacy stk.js decoder. Real .stk exported by
  8.4-rc still missing.
- Text: no custom scheme in the manifest and no registrable prefix
  found; nothing registered.
- Cloud: no cloud reference/code route found; nothing connected.
- Live catalog: PARTIAL honest, not obtained. The Auto Server logic
  is inside the DexProtector native VMP (LibStarkVPN dispatch,
  encrypted assets.dat; no endpoint strings in dex/resources, only
  FCM/analytics). No Play Integrity/AppCheck evidence; no bypass.
- Static supplied card (same CAT 164 tanda, owner order): serves only
  the extracted phone copy in `stark-vpn-reloaded-catalog.json`
  (tweaks v25.0, 210 entries / 207 configs, 1980 leaf fields, 0
  sealed, extracted 2026-12-21), exactly as extracted plus the
  minimal honest-partial status; card labelled "(Parcial)". It is
  not a live download and never refreshes by itself: a new copy is
  installed manually. requests [], no download API, no ad IDs.
- Counts: apps 215->216 (new card), formats 349, supplied 139
  (already counted), text 152. CATALOG_VERSION stays 164.
- No tokens/env needed.
