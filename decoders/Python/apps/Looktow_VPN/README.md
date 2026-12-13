# Looktow VPN 1.0.9

- App: Looktow VPN, package `com.vpn.looktow`, versionName 1.0.9,
  versionCode 9. Genuine Play build verified before analysis
  (signing certificate SHA-256
  `fcb5d6282ceda4f5e8cc84d4bc15a23418eba4b091b951c5819d2917caca6517`).
- Family `michael.code.dev.sshsslopenvpn` (SSH/OpenVPN), obfuscated
  defpackage + PairIP.
- Decoder: `looktow.py` (standard library only, pure-Python AES).
  CLI: no args = live fetch, `<file>` = saved POST response wrapper,
  `--self-test`.

## Live catalog — VERIFIED_REAL (2026-12-13)

- `POST https://ball-vpnproxy.online/Looktow/update.php`
  (Volley StringRequest, form params: `array` telemetry JSON,
  `AndroidID`, `Sdkversion`, `integrityApi=655442442128`, `userAgent`,
  `versionCode=9`, `versionFile`, `packageName`, `CheckSign`,
  `isUpdate`). Play Integrity is only requested if the server asks;
  the current response is `isUpdate=true, PlayIntegrity=false` and the
  app re-POSTs `isUpdate=true` without a token and uses the config.
- Response `{"config": base64, "isUpdate": true,
  "PlayIntegrity": false}`; `config` = AES-256-CBC/PKCS7, zero IV,
  key = SHA-256(CheckSign), where CheckSign is the SHA-1 of the Play
  signing certificate in hex with `:` after every byte pair. The `:`
  separator is the prefs default and the server sends no `:` field in
  the current response. **A GET without params returns a different
  config that does NOT decrypt with `:` — the broker must POST.**
  The server sometimes truncates the chunked body; the broker retry
  policy (transient failures) covers it, and the standalone CLI
  retries up to 4 times.
- Decrypted live catalog, 0 sealed fields (Base64 audit clean):
  ConfigVersion 339, 11 Servers (TH 01-05, SERVER 01-06, hosts
  `co.*.looktow-vpn1.online`, IP, groups df/ais/true/dtac),
  17 Networks (AIS/DTAC/TRUE, Payload, Sni, UN/PW in clear,
  SSH 191 / Dropbear 109 / OpenVPN TCP 443, detail HTML),
  Online (11), listIP (11), ConfigCertOvpn (2 OpenVPN profiles in
  clear), App/Notify/AutoUser/ReleaseNotes.
- The result JSON carries only decrypted catalog data
  (`catalog_output()` drops the App update link and any
  download-API/ad-ID keys if the vendor adds them).

## File / text / cloud

None. No own scheme and no import/export in the manifest; live
catalog only. Nothing is registered in file-formats/text-formats.

## Icon

- `Looktow_VPN.png` / `looktow-vpn.png`: 512x512 PNG from the genuine
  XAPK, SHA-256 `31dbaf23458f905dfc54af9b206f0602d81897a156ffdcf6f59690ec232a7c19`.

## Integration (CAT 114)

- Catalog card via supplied-integrations (`looktow-vpn`, CONNECTED):
  the broker POSTs the fixed app params and the worker decrypts
  offline with `looktow.py` (branch `Looktow_VPN` in
  `supplied_bridge.decode_one`, with `catalog_output()`).
