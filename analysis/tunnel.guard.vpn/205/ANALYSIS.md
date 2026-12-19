# TunelGuard VPN 20.5 — re-analysis (build 205)

- App `tunnel.guard.vpn`, versionName 20.5, versionCode 205 (APKS name `_34_`
  is not the versionCode). Splits: base + arm64_v8a (20 .so incl.
  libfrkudp.so sha256 2c825771…) + xhdpi. Base sha256 2c0e812a…
- Code: SpeedTunnel by tekidoer, PairIP license, integrity.properties present
  but no requestIntegrityToken in app code; catalog opens anonymously.
  Pedro does not need to send the catalog via channel.
- Catalog: bundled seed native (eBase64.nBundledConfig), source migration in
  ss (url_updater from decrypted seed), live GET tg.js plain, STGCM3 envelope,
  TGCR1/u8:/UTF-16-XOR fields — same method as build 177, keys unchanged
  (verified by GCM tag on the live envelope 2026-12-18).
- Live: Version 7.3, config_revision 73, minimum_app_version 181,
  54 servers (52 PREMIUM/2 VIP/0 FREE), 1065 tweaks, 12706 leaf fields after
  stripping url_updater + 7 ad IDs, 0 sealed.
- File: .tgv only; ExportActivity builds TGV_CONFIG (MyPass/DeviceID/
  ExpireDate/isPassON), native TekProtect encrypt/decrypt. Synthetic verified
  with the existing CBC decoder; real exported .tgv still pending (since 17.7).
- Text/cloud: no proprietary scheme, no cloud config link.
- Icon xxxhdpi webp byte-identical to repo (a1be636a…).
