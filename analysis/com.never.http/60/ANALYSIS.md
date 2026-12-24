# NEVER VPN 60 (vc60) — CAT169 analysis only, NOT integrated

Package `com.never.http`, versionName/versionCode 60/60, minSdk 24,
targetSdk 36, author HYDRA PROJECT. Real VPN (4 VpnServices; SSH, Proxy,
SSL+Payload, SlowDNS, Hysteria, V2Ray, DNSTT, FastDNS, TunnelDNS, KTUN).
APK SHA-256 `a91786c12e29e79a8627e84861ee856b4dc85e86159574d399927794c72658f3`.
Repeat of v49/v53 analyses; never catalogued, no card/format in CAT169.

## Blocker: KovSec + Pairip sealed code
Visible DEX is a 46 KB stub; real classes live in encrypted
`assets/protection/kov-sec.dat` loaded by libkov-sec.so, with integrity
verify and Pairip license check. Vault decryption is blocked by standing
rule and was not attempted. Without that code the config cipher, catalog
URL and fields cannot be verified: 0 fields opened, everything sealed.

## Routes
- File: import/export UI exists and bundled `config.json`=`config.mvgl`=
  `config.mvgm` (obfuscated blob) suggests .mvgl/.mvgm, but no real export
  and no visible code: extension/format/fields unconfirmed.
- Text: no own scheme/deep link evidenced.
- Cloud: premium account/HWID evidenced, endpoint sealed.
- Live: v49 GitHub-raw catalog (FREE/PREMIUM/CUSTOM) answered HTTP 200 on
  2026-12-24, but inner AES-256-CBC key comes from the KovSec VM KDF and
  per-server fields have their own key: 0 servers/fields opened.

To advance: a real exported sample, phone-extracted catalog copy, or leave
it out of the catalog (current state).
