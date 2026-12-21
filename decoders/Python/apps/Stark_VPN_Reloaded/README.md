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
  FCM/analytics). No Play Integrity/AppCheck evidence. The owner
  sends the catalog/app-data ZIP from the phone for the channel;
  no bypass. FILE_ONLY supplied entry, requests [], no card.
- Counts over base 212/348/135/151: apps 212, formats 348,
  supplied 136, text 151. CATALOG_VERSION stays 164 (same tanda).
- No tokens/env needed.
